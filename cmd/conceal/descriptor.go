// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
)

const (
	descriptorHeader = "X-Confidential-Layer"
	fixtureKeyPrefix = "fixture:"
	trusteeKeyPrefix = "kbs:///"
	descriptorDomain = "confidential-snapshotter/layer/v1\x00"
	verityBlockSize  = 4096
)

type verityInfo struct {
	DataBlocks int64  `json:"data_blocks"`
	Root       string `json:"root"`
	Salt       string `json:"salt"`
}

type preparedLayer struct {
	DiffID      digest.Digest `json:"diff_id"`
	Config      digest.Digest `json:"config"`
	Index       int           `json:"index"`
	Count       int           `json:"count"`
	Verity      verityInfo    `json:"verity"`
	EROFSVerity verityInfo    `json:"erofs_verity"`
}

type layerDescriptor struct {
	Version  int           `json:"version"`
	Manifest digest.Digest `json:"manifest"`
	Layer    digest.Digest `json:"layer"`
	ChainID  digest.Digest `json:"chain_id"`
	Blob     digest.Digest `json:"blob"`
	KeyRef   string        `json:"key_ref"`
	Size     int64         `json:"size"`
	preparedLayer
}

type signedLayer struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func decodePEM(data []byte, label string) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != label {
		return nil, fmt.Errorf("expected one %s PEM block", label)
	}
	return block.Bytes, nil
}

func workerSigningKey(data []byte) (ed25519.PrivateKey, error) {
	der, err := decodePEM(data, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signing, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("worker signing key must be Ed25519")
	}
	return signing, nil
}

func verifierKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeVerifierKey(raw)
}

func decodeVerifierKey(raw []byte) (ed25519.PublicKey, error) {
	der, err := decodePEM(raw, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("worker public key must be Ed25519")
	}
	return public, nil
}

func validKeyRepository(repository string) bool {
	if len(repository) == 0 || len(repository) > 63 {
		return false
	}
	for i, c := range repository {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && (c == '_' || c == '-')) {
			continue
		}
		return false
	}
	return true
}

func signLayer(key ed25519.PrivateKey, d layerDescriptor) ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedLayer{
		Payload: payload, Signature: ed25519.Sign(key, append([]byte(descriptorDomain), payload...)),
	})
}

func decodeLayer(data []byte, key ed25519.PublicKey) (layerDescriptor, error) {
	var envelope signedLayer
	var d layerDescriptor
	if err := json.Unmarshal(data, &envelope); err != nil {
		return d, err
	}
	// The host uses the envelope for cache bookkeeping. The mount consumer
	// always supplies a public key from its trusted configuration.
	if key != nil && !ed25519.Verify(key, append([]byte(descriptorDomain), envelope.Payload...), envelope.Signature) {
		return d, fmt.Errorf("invalid layer descriptor signature")
	}
	if err := json.Unmarshal(envelope.Payload, &d); err != nil {
		return d, err
	}
	return d, d.validate()
}

func (d layerDescriptor) validate() error {
	for _, value := range []digest.Digest{d.Manifest, d.Config, d.Layer, d.ChainID, d.Blob, d.DiffID} {
		if value.Validate() != nil || value.Algorithm() != digest.SHA256 {
			return fmt.Errorf("invalid SHA-256 digest %q in layer descriptor", value)
		}
	}
	if d.KeyRef != fixtureKeyPrefix+d.DiffID.String() {
		resource, ok := strings.CutPrefix(d.KeyRef, trusteeKeyPrefix)
		repository, suffix, separator := strings.Cut(resource, "/")
		if !ok || !separator || !validKeyRepository(repository) || suffix != "confidential-layer/"+d.DiffID.Encoded() {
			return fmt.Errorf("invalid layer key reference")
		}
	}
	if d.Version != 1 || d.Count <= 0 || d.Index < 0 || d.Index >= d.Count {
		return fmt.Errorf("invalid descriptor version or layer position")
	}
	if d.Size < 2*verityBlockSize || d.Size%verityBlockSize != 0 ||
		!d.Verity.valid(d.Size/verityBlockSize) {
		return fmt.Errorf("invalid backing file geometry")
	}
	if !d.EROFSVerity.valid(d.Verity.DataBlocks) {
		return fmt.Errorf("missing or invalid inner EROFS verity geometry")
	}
	return nil
}

func (v verityInfo) valid(maxBlocks int64) bool {
	if v.DataBlocks <= 0 || v.DataBlocks >= maxBlocks {
		return false
	}
	for _, value := range []string{v.Root, v.Salt} {
		if raw, err := hex.DecodeString(value); err != nil || len(raw) != 32 || value != strings.ToLower(value) {
			return false
		}
	}
	return true
}

func descriptorPath(root string, manifest digest.Digest, index int) string {
	return filepath.Join(root, "descriptors", manifest.Encoded(), strconv.Itoa(index)+".json")
}

// verifyRootfs authenticates the image and the ordered lower devices. It emits
// verity parameters for the caller to enforce on reads before unlocking LUKS.
func verifyRootfs(manifest digest.Digest, key ed25519.PublicKey, root string, mounts []mount.Mount) ([]layerDescriptor, error) {
	if manifest.Validate() != nil || manifest.Algorithm() != digest.SHA256 || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("a trusted manifest digest and Ed25519 public key are required")
	}
	if len(mounts) < 2 || mounts[len(mounts)-1].Type != "confidential-upper" {
		return nil, fmt.Errorf("expected ordered lowers and one private upper")
	}
	count := len(mounts) - 1
	ordered := make([]layerDescriptor, count)
	diffs := make([]digest.Digest, 0, count)
	for i := range ordered {
		data, err := readSignedLayer(descriptorPath(root, manifest, i))
		if err != nil {
			return nil, fmt.Errorf("read descriptor for authorized image %s layer %d: %w", manifest, i, err)
		}
		d, err := decodeLayer(data, key)
		if err != nil {
			return nil, fmt.Errorf("verify layer %d: %w", i, err)
		}
		diffs = append(diffs, d.DiffID)
		if d.Manifest != manifest || d.Index != i || d.Count != count || d.ChainID != identity.ChainID(diffs) ||
			(i > 0 && d.Config != ordered[0].Config) {
			return nil, fmt.Errorf("descriptor does not match authorized image or layer order at index %d", i)
		}
		lower := mounts[count-1-i]
		expected := filepath.Join(root, "blobs", d.Blob.Encoded())
		if lower.Type != "confidential-lower" || lower.Source != expected {
			return nil, fmt.Errorf("backing does not match signed layer at index %d", i)
		}
		info, err := backingFile(expected)
		if err != nil {
			return nil, err
		}
		if info.Size() != d.Size {
			return nil, fmt.Errorf("backing size differs from signed size at index %d", i)
		}
		ordered[i] = d
	}
	return ordered, nil
}

func emitVerifiedMounts(out io.Writer, input io.Reader, key ed25519.PublicKey, manifest digest.Digest, root string) error {
	var groups [][]mount.Mount
	if err := json.NewDecoder(input).Decode(&groups); err != nil {
		return err
	}
	if len(groups) == 0 {
		return fmt.Errorf("expected at least one rootfs")
	}
	var selected []layerDescriptor
	for _, group := range groups {
		layers, err := verifyRootfs(manifest, key, root, group)
		if err != nil {
			return err
		}
		selected = layers
	}
	// Emit top first, the order expected by overlayfs.
	for i := len(selected) - 1; i >= 0; i-- {
		d := selected[i]
		fixtureKey, ok := strings.CutPrefix(d.KeyRef, fixtureKeyPrefix+"sha256:")
		if !ok {
			return fmt.Errorf("fixture mount verifier requires a fixture key reference")
		}
		if _, err := fmt.Fprintf(out, "%s\t%s\t%d\t%s\t%s\t%d\t%s\t%s\n",
			d.Blob.Encoded(), fixtureKey, d.Verity.DataBlocks, d.Verity.Salt, d.Verity.Root,
			d.EROFSVerity.DataBlocks, d.EROFSVerity.Salt, d.EROFSVerity.Root); err != nil {
			return err
		}
	}
	return nil
}

func readSignedLayer(path string) ([]byte, error) {
	info, err := backingFile(path)
	if err != nil {
		return nil, err
	}
	const limit = 8192
	if info.Size() > limit {
		return nil, fmt.Errorf("signed layer descriptor is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("signed layer descriptor is too large")
	}
	return data, nil
}
