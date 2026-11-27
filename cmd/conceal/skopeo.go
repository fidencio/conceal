// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/pkg/archive/compression"
	"github.com/containerd/platforms"
	docker "github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/fidencio/conceal/internal/erofs"
)

type imageResolution struct {
	Manifest    digest.Digest        `json:"manifest"`
	Layers      []ocispec.Descriptor `json:"layers"`
	DiffIDs     []digest.Digest      `json:"diff_ids"`
	RecoveryIDs []digest.Digest      `json:"recovery_ids"`
	Metadata    [][]byte             `json:"metadata"`
	Config      []byte               `json:"config"`
}

type imageResolveRequest struct {
	Image    string           `json:"image"`
	Platform ocispec.Platform `json:"platform"`
}

type workerImage struct {
	imageResolution
	config digest.Digest
	chains []digest.Digest
}

func (w *worker) resolveImage(ctx context.Context, req imageResolveRequest, authorize func(string, digest.Digest) bool) (imageResolution, error) {
	ref, err := docker.ParseDockerRef(req.Image)
	if err != nil || docker.Domain(ref) != w.registry {
		return imageResolution{}, deniedPull
	}
	if req.Platform.OS == "" || req.Platform.Architecture == "" {
		return imageResolution{}, invalidPull
	}
	name := ref.String()
	var expected digest.Digest
	if canonical, ok := ref.(docker.Canonical); ok {
		expected = canonical.Digest()
	}
	if !authorize(ref.Name(), expected) {
		return imageResolution{}, errWorkerAccessDenied
	}
	authfile, cleanup, err := w.registryAuthFile(ctx)
	if err != nil {
		return imageResolution{}, fmt.Errorf("%w: %w", registryAccess, err)
	}
	defer cleanup()
	platform := platforms.Only(platforms.Normalize(req.Platform))
	var ancestry [][]byte
	remaining := maxResolutionMetadata
	for range 8 {
		raw, err := w.inspect(ctx, authfile, "docker://"+name)
		if err != nil {
			return imageResolution{}, fmt.Errorf("%w: %w", registryMetadata, err)
		}
		if len(raw) > remaining {
			return imageResolution{}, fmt.Errorf("OCI image resolution metadata exceeds the size limit")
		}
		remaining -= len(raw)
		resolved := digest.FromBytes(raw)
		if expected != "" && resolved != expected {
			return imageResolution{}, fmt.Errorf("OCI manifest or index digest mismatch")
		}
		pinned, err := docker.ParseDockerRef(ref.Name() + "@" + resolved.String())
		if err != nil {
			return imageResolution{}, err
		}
		if err := w.verifySourcePolicy(ctx, pinned, authfile, ancestry...); err != nil {
			return imageResolution{}, fmt.Errorf("%w: %w", publisherCheck, err)
		}
		var index ocispec.Index
		if err := json.Unmarshal(raw, &index); err != nil {
			return imageResolution{}, err
		}
		if index.Manifests == nil {
			image, err := w.inspectImage(ctx, "docker://"+ref.Name()+"@"+resolved.String(), resolved, authfile)
			if len(image.Config) > remaining {
				return imageResolution{}, fmt.Errorf("OCI image resolution metadata exceeds the size limit")
			}
			image.Metadata = append(ancestry, image.Metadata...)
			if err != nil {
				return imageResolution{}, fmt.Errorf("%w: %w", registryMetadata, err)
			}
			return image.imageResolution, nil
		}
		ancestry = append(ancestry, raw)
		sort.SliceStable(index.Manifests, func(i, j int) bool {
			a, b := index.Manifests[i].Platform, index.Manifests[j].Platform
			if a == nil || b == nil {
				return a != nil
			}
			return platform.Less(*a, *b)
		})
		expected = ""
		for _, desc := range index.Manifests {
			if desc.Platform == nil || platform.Match(*desc.Platform) {
				expected = desc.Digest
				break
			}
		}
		if expected.Validate() != nil || expected.Algorithm() != digest.SHA256 {
			return imageResolution{}, fmt.Errorf("OCI index has no valid manifest for the requested platform")
		}
		if !authorize(ref.Name(), expected) {
			return imageResolution{}, errWorkerAccessDenied
		}
		name = ref.Name() + "@" + expected.String()
	}
	return imageResolution{}, fmt.Errorf("OCI image index nesting exceeds supported depth")
}

func (w *worker) inspect(ctx context.Context, authfile, image string, opts ...string) ([]byte, error) {
	if err := w.authorizeOwner(ctx); err != nil {
		return nil, err
	}
	if w.registryNetwork != nil {
		return w.registryMetadata(ctx, strings.TrimPrefix(image, "docker://"), authfile, nil)
	}
	args := []string{"inspect", "--tls-verify=true", "--raw"}
	if authfile != "" {
		args = append(args, "--authfile", authfile)
	}
	return commandOutput(ctx, w.skopeo, append(append(args, opts...), image)...)
}

func (w *worker) inspectImage(ctx context.Context, pinned string, expected digest.Digest, authfile string) (workerImage, error) {
	var image workerImage
	raw, err := w.inspect(ctx, authfile, pinned)
	if err != nil {
		return image, err
	}
	if digest.FromBytes(raw) != expected {
		return image, fmt.Errorf("OCI manifest digest mismatch")
	}
	manifestRaw := raw
	var manifest ocispec.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return image, err
	}
	if manifest.SchemaVersion != 2 || len(manifest.Layers) == 0 || len(manifest.Layers) > 1024 {
		return image, fmt.Errorf("expected a single OCI or Docker image manifest with layers")
	}
	for _, desc := range append([]ocispec.Descriptor{manifest.Config}, manifest.Layers...) {
		if desc.Digest.Validate() != nil || desc.Digest.Algorithm() != digest.SHA256 || desc.Size <= 0 || len(desc.URLs) != 0 {
			return image, fmt.Errorf("expected SHA-256 descriptors with blobs served by the registry")
		}
	}
	if w.registryNetwork != nil {
		if err := w.authorizeOwner(ctx); err != nil {
			return image, err
		}
		raw, err = w.registryMetadata(ctx, strings.TrimPrefix(pinned, "docker://"), authfile, &manifest.Config)
	} else {
		raw, err = w.inspect(ctx, authfile, pinned, "--config")
	}
	if err != nil {
		return image, err
	}
	if digest.FromBytes(raw) != manifest.Config.Digest || int64(len(raw)) != manifest.Config.Size {
		return image, fmt.Errorf("OCI config digest or size mismatch")
	}
	var config ocispec.Image
	if err := json.Unmarshal(raw, &config); err != nil {
		return image, err
	}
	diffs := config.RootFS.DiffIDs
	if config.RootFS.Type != "layers" || len(diffs) != len(manifest.Layers) {
		return image, fmt.Errorf("OCI layer count or rootfs type mismatch")
	}
	chains := make([]digest.Digest, len(diffs))
	recoveryIDs := make([]digest.Digest, len(diffs))
	for i, diff := range diffs {
		if diff.Validate() != nil || diff.Algorithm() != digest.SHA256 {
			return image, fmt.Errorf("invalid DiffID at layer %d", i)
		}
		if _, err := layerCompression(manifest.Layers[i].MediaType); err != nil {
			return image, err
		}
		chains[i] = diff
		recoveryIDs[i] = w.recovery.id(diff)
	}
	return workerImage{
		imageResolution: imageResolution{Manifest: expected, Layers: manifest.Layers, DiffIDs: diffs, RecoveryIDs: recoveryIDs, Metadata: [][]byte{manifestRaw}, Config: raw},
		config:          manifest.Config.Digest, chains: identity.ChainIDs(chains),
	}, nil
}

func (w *worker) prepareImageLayer(ctx context.Context, pinned string, req layerRequest, source ocispec.Descriptor, descriptor *layerDescriptor, authfile string) (string, error) {
	if req.Backing != "" {
		record, err := w.recovery.open(descriptor.DiffID, req.Recovery)
		if err != nil {
			return "", fmt.Errorf("%w: %w", layerRecovery, err)
		}
		// The production recovery envelope authenticates its contents with
		// a separate key, so an expired signer does not strand cached backing.
		var verifier ed25519.PublicKey
		if w.authority == nil {
			verifier = w.signing.Public().(ed25519.PublicKey)
		}
		previous, err := decodeLayer(record.Descriptor, verifier)
		if err != nil {
			return "", err
		}
		if previous.DiffID != descriptor.DiffID || previous.Blob != req.Backing || previous.KeyRef != descriptor.KeyRef {
			return "", layerRecovery
		}
		// A different compression or encoding of the same DiffID must
		// still be verified before it can share the original backing.
		if previous.Layer != source.Digest || record.MediaType != source.MediaType {
			if err := w.fetchLayer(ctx, pinned, source, descriptor.DiffID, io.Discard, authfile); err != nil {
				return "", fmt.Errorf("%w: %w", layerInput, err)
			}
		}
		descriptor.EROFSVerity = previous.EROFSVerity
		descriptor.Blob, descriptor.Size, descriptor.Verity = previous.Blob, previous.Size, previous.Verity
		return "", nil
	}
	work, err := os.MkdirTemp(w.root, ".prepare-")
	if err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	path, err := w.sealImageLayer(ctx, pinned, work, source, descriptor, authfile)
	if err != nil {
		os.RemoveAll(work)
	}
	return path, err
}

func (w *worker) sealImageLayer(ctx context.Context, pinned, work string, source ocispec.Descriptor, descriptor *layerDescriptor, authfile string) (string, error) {
	tar := filepath.Join(work, "layer.tar")
	out, err := os.OpenFile(tar, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	err = w.fetchLayer(ctx, pinned, source, descriptor.DiffID, out, authfile)
	closeErr := out.Close()
	if err != nil {
		return "", fmt.Errorf("%w: %w", layerInput, err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, closeErr)
	}
	if err := verifyLayerArchive(ctx, tar, w.layerLimit()); err != nil {
		return "", fmt.Errorf("%w: %w", layerInput, err)
	}
	erofsPath := filepath.Join(work, "layer.erofs")
	if err := convertVerifiedTar(ctx, tar, erofsPath, source.Digest); err != nil {
		return "", fmt.Errorf("%w: %w", layerConversion, err)
	}
	if err := os.Remove(tar); err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	salt := descriptor.DiffID.Encoded()
	// Match the regular EROFS differ's default salt for the plaintext image.
	erofsVerity, err := appendVerity(ctx, erofsPath, filepath.Join(work, "erofs.tree"), strings.Repeat("0", 64), true)
	if err != nil {
		return "", fmt.Errorf("%w: %w", layerIntegrity, err)
	}
	descriptor.EROFSVerity = erofsVerity
	sealed := filepath.Join(work, "layer.img")
	if err := w.sealLayer(ctx, erofsPath, sealed, descriptor.DiffID); err != nil {
		return "", fmt.Errorf("%w: %w", layerSealing, err)
	}
	if err := os.Remove(erofsPath); err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	descriptor.Verity, err = appendVerity(ctx, sealed, filepath.Join(work, "tree"), salt, false)
	if err != nil {
		return "", fmt.Errorf("%w: %w", layerIntegrity, err)
	}
	f, err := os.Open(sealed)
	if err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	descriptor.Size = info.Size()
	descriptor.Blob, err = digest.FromReader(pullReader{ctx, f})
	if err != nil {
		return "", fmt.Errorf("%w: %w", scratchIO, err)
	}
	return sealed, nil
}

func convertVerifiedTar(ctx context.Context, tar, path string, layer digest.Digest) error {
	f, err := os.Open(tar)
	if err != nil {
		return err
	}
	defer f.Close()
	return erofs.ConvertLayer(ctx, f, path, layer)
}

func layerCompression(mediaType string) (compression.Compression, error) {
	switch mediaType {
	case ocispec.MediaTypeImageLayer + "+encrypted":
		return compression.Uncompressed, nil
	case ocispec.MediaTypeImageLayerGzip + "+encrypted":
		return compression.Gzip, nil
	case ocispec.MediaTypeImageLayerZstd + "+encrypted":
		return compression.Zstd, nil
	case ocispec.MediaTypeImageLayer, images.MediaTypeDockerSchema2Layer:
		return compression.Uncompressed, nil
	case ocispec.MediaTypeImageLayerGzip, images.MediaTypeDockerSchema2LayerGzip:
		return compression.Gzip, nil
	case ocispec.MediaTypeImageLayerZstd, images.MediaTypeDockerSchema2LayerZstd:
		return compression.Zstd, nil
	default:
		return compression.Unknown, fmt.Errorf("unsupported layer media type %q", mediaType)
	}
}

type pullReader struct {
	ctx context.Context
	io.Reader
}

func (r pullReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func (w *worker) verifyLayer(ctx context.Context, src io.Reader, desc ocispec.Descriptor, diff digest.Digest, out io.Writer) error {
	if desc.Size < 1 || desc.Size > w.layerLimit() {
		return fmt.Errorf("OCI layer exceeds the source size limit or is empty")
	}
	compressed := desc.Digest.Verifier()
	limited := &io.LimitedReader{R: pullReader{ctx, src}, N: desc.Size}
	raw := io.TeeReader(limited, compressed)
	plaintext := raw
	var decryptedDigest digest.Verifier
	if strings.HasSuffix(desc.MediaType, "+encrypted") {
		stream, plainDigest, err := w.decryptSourceLayer(ctx, desc, raw)
		if err != nil {
			return err
		}
		decryptedDigest = plainDigest.Verifier()
		plaintext = io.TeeReader(stream, decryptedDigest)
	}
	decoded, err := compression.DecompressStream(plaintext)
	if err != nil {
		return err
	}
	defer decoded.Close()
	expected, err := layerCompression(desc.MediaType)
	if err != nil {
		return err
	}
	if decoded.GetCompression() != expected {
		return fmt.Errorf("OCI layer compression does not match the media type")
	}
	uncompressed := diff.Verifier()
	expanded := &io.LimitedReader{R: decoded, N: w.layerLimit()}
	if _, err := io.Copy(io.MultiWriter(out, uncompressed), expanded); err != nil {
		return err
	}
	if expanded.N == 0 {
		var extra [1]byte
		if n, err := io.ReadFull(decoded, extra[:]); n != 0 || err != io.EOF {
			return fmt.Errorf("OCI layer exceeds the expanded layer limit or is malformed")
		}
	}
	if _, err := io.Copy(io.Discard, plaintext); err != nil {
		return err
	}
	if limited.N != 0 {
		return fmt.Errorf("OCI layer size mismatch")
	}
	var extra [1]byte
	if n, err := io.ReadFull(pullReader{ctx, src}, extra[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("OCI layer size mismatch")
	}
	if !compressed.Verified() {
		return fmt.Errorf("OCI layer digest mismatch")
	}
	if decryptedDigest != nil && !decryptedDigest.Verified() {
		return fmt.Errorf("decrypted OCI layer digest mismatch")
	}
	if !uncompressed.Verified() {
		return fmt.Errorf("OCI DiffID mismatch")
	}
	return nil
}

func appendVerity(ctx context.Context, path, tree, salt string, superblock bool) (verityInfo, error) {
	info, err := backingFile(path)
	if err != nil {
		return verityInfo{}, err
	}
	if info.Size()%verityBlockSize != 0 {
		return verityInfo{}, fmt.Errorf("unaligned verity data")
	}
	treeFile, err := os.OpenFile(tree, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return verityInfo{}, err
	}
	// Reserve the padded superblock even when a one-block data device has no
	// separate hash blocks.
	if superblock {
		err = treeFile.Truncate(verityBlockSize)
	}
	if err := errors.Join(err, treeFile.Close()); err != nil {
		return verityInfo{}, err
	}
	blocks := info.Size() / verityBlockSize
	args := []string{"format", "--format=1", "--hash=sha256", "--data-block-size=4096",
		"--hash-block-size=4096", fmt.Sprintf("--data-blocks=%d", blocks), "--salt=" + salt}
	if !superblock {
		args = append(args, "--no-superblock")
	}
	raw, err := commandOutput(ctx, "veritysetup", append(args, path, tree)...)
	if err != nil {
		return verityInfo{}, err
	}
	var root string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "Root hash:"); ok {
			root = strings.TrimSpace(value)
			break
		}
	}
	if value, err := hex.DecodeString(root); err != nil || len(value) != 32 {
		return verityInfo{}, fmt.Errorf("veritysetup did not return a SHA-256 root hash")
	}
	src, err := os.Open(tree)
	if err != nil {
		return verityInfo{}, err
	}
	defer src.Close()
	defer os.Remove(tree)
	dest, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return verityInfo{}, err
	}
	defer dest.Close()
	n, err := io.Copy(dest, pullReader{ctx, src})
	if err != nil {
		return verityInfo{}, err
	}
	if n == 0 || n%verityBlockSize != 0 {
		return verityInfo{}, fmt.Errorf("invalid dm-verity tree size")
	}
	if err := dest.Chmod(0400); err != nil {
		return verityInfo{}, err
	}
	if err := dest.Sync(); err != nil {
		return verityInfo{}, err
	}
	return verityInfo{DataBlocks: blocks, Root: root, Salt: salt}, dest.Close()
}

func commandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(name), exit, strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}
