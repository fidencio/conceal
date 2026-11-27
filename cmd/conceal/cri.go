// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	docker "github.com/distribution/reference"
	"github.com/moby/locker"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// containerd also uses this legacy annotation when the CRI image
// runtime handler is empty. Reject that ambiguity for confidential pulls.
const legacyRuntimeHandler = "io.containerd.cri.runtime-handler"

type imageService struct {
	cri.UnimplementedImageServiceServer
	backend            cri.ImageServiceClient
	runtime            cri.RuntimeServiceClient
	client             *containerd.Client
	snapshotter        string
	defaultSnapshotter string
	root               string
	key                ed25519.PublicKey
	worker             *preparationClient
	pulls              locker.Locker
	layers             locker.Locker
	layerSlots         chan struct{}
}

func serveImages(socket, upstream, snapshotter, defaultSnapshotter, root, endpoint, public, caPath, certPath, keyPath string, layerParallelism int) error {
	if layerParallelism < 1 || layerParallelism > 128 {
		return fmt.Errorf("CRI layer parallelism must be between 1 and 128")
	}
	if !filepath.IsAbs(upstream) || root == "" || snapshotter == "" || socket == upstream {
		return fmt.Errorf("CRI wrapper requires a distinct absolute containerd socket, snapshotter, and cache root")
	}
	if defaultSnapshotter == "" || defaultSnapshotter == snapshotter {
		return fmt.Errorf("CRI wrapper requires a default CRI image snapshotter distinct from Conceal")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	key, err := verifierKey(public)
	if err != nil {
		return fmt.Errorf("load trusted worker public key: %w", err)
	}
	transport, err := preparationTransport(caPath, certPath, keyPath)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	worker, err := newPreparationClient(root, endpoint, &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, key)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient("unix://"+upstream, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	client, err := containerd.NewWithConn(conn)
	if err != nil {
		return err
	}
	service := &imageService{
		backend: cri.NewImageServiceClient(conn), runtime: cri.NewRuntimeServiceClient(conn),
		client: client, snapshotter: snapshotter,
		root: root, key: key, worker: worker, defaultSnapshotter: defaultSnapshotter,
		layerSlots: make(chan struct{}, layerParallelism),
	}
	return serveUnix(socket, func(server *grpc.Server) {
		cri.RegisterImageServiceServer(server, service)
	})
}

func (s *imageService) PullImage(ctx context.Context, req *cri.PullImageRequest) (*cri.PullImageResponse, error) {
	snapshotter, err := s.requestSnapshotter(ctx, req.GetImage(), req.GetSandboxConfig())
	if err != nil {
		return nil, err
	}
	ref, err := docker.ParseDockerRef(req.GetImage().GetImage())
	if err != nil {
		if snapshotter != s.snapshotter {
			return s.backend.PullImage(ctx, req)
		}
		return nil, status.Error(codes.InvalidArgument, "invalid image reference")
	}
	name := ref.String()
	// Native and confidential pulls publish shared image references. Keep
	// pulls through this endpoint from moving the same tag concurrently.
	s.pulls.Lock(name)
	defer s.pulls.Unlock(name)
	if snapshotter != s.snapshotter {
		return s.backend.PullImage(ctx, req)
	}
	// Immutable references can hit the completed cache even while the
	// preparation worker and source registry are offline.
	if _, pinned := ref.(docker.Canonical); pinned {
		cached, err := s.backend.ImageStatus(ctx, &cri.ImageStatusRequest{Image: req.GetImage()})
		if err == nil && cached.GetImage() != nil {
			ready := s.confidentialImageStatus(ctx, req.GetImage(), cached)
			if ready.GetImage() != nil {
				return &cri.PullImageResponse{ImageRef: ready.GetImage().GetId()}, nil
			}
		}
	}
	image, err := s.stagePull(ctx, name)
	if err != nil {
		return nil, criPullError(err, resolutionFailed)
	}
	imageID, err := s.registerImage(ctx, ref, image)
	if err != nil {
		return nil, criPullError(err, registration)
	}
	return &cri.PullImageResponse{ImageRef: imageID}, nil
}

// Only the CRI PullImage handler can contact the preparation worker. Stage
// every layer before registering the image locally.
func (s *imageService) stagePull(ctx context.Context, name string) (imageResolution, error) {
	image, err := s.worker.resolve(ctx, imageResolveRequest{Image: name, Platform: platforms.DefaultSpec()})
	if err != nil {
		return imageResolution{}, err
	}
	if !validWorkerDigest(image.Manifest) || len(image.DiffIDs) == 0 || len(image.Layers) != len(image.DiffIDs) || len(image.RecoveryIDs) != len(image.DiffIDs) {
		return imageResolution{}, workerProtocol
	}
	for i, diff := range image.DiffIDs {
		if !validWorkerDigest(diff) || !validWorkerDigest(image.RecoveryIDs[i]) {
			return imageResolution{}, workerProtocol
		}
	}
	ref, err := docker.ParseDockerRef(name)
	if err != nil {
		return imageResolution{}, err
	}
	if _, _, err := registrationMetadata(ref, image); err != nil {
		return imageResolution{}, fmt.Errorf("%w: %w", workerProtocol, err)
	}
	if err := s.stageLayers(ctx, name, image); err != nil {
		return imageResolution{}, err
	}
	return image, nil
}

func (s *imageService) stageLayers(ctx context.Context, name string, image imageResolution) error {
	group, stageCtx := errgroup.WithContext(ctx)
	group.SetLimit(max(1, cap(s.layerSlots)))
	for i, chain := range identity.ChainIDs(slices.Clone(image.DiffIDs)) {
		if stageCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			if err := stageCtx.Err(); err != nil {
				return err
			}
			layer := layerRequest{
				SourceIndexes: image.Metadata[:len(image.Metadata)-1],
				Image:         name,
				Manifest:      image.Manifest,
				Layer:         image.Layers[i].Digest,
				ChainID:       chain,
			}
			if err := s.stageLayer(stageCtx, layer, image.RecoveryIDs[i], i); err != nil {
				return layerStageError{index: i, cause: err}
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *imageService) stageLayer(ctx context.Context, layer layerRequest, recoveryID digest.Digest, index int) error {
	s.layers.Lock(recoveryID.String())
	defer s.layers.Unlock(recoveryID.String())

	chain := filepath.Join(s.root, "refs", layer.ChainID.Encoded())
	record, err := os.ReadFile(chain)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var existing digest.Digest
	if err == nil {
		existing, err = digest.Parse(strings.TrimSpace(string(record)))
		if err != nil || !validWorkerDigest(existing) {
			return fmt.Errorf("invalid existing layer reference")
		}
		backing, err := blobPath(s.root, existing.String())
		if err != nil {
			return err
		}
		if _, err = backingFile(backing); err != nil {
			return fmt.Errorf("existing layer backing: %w", err)
		}
		if _, err = os.Lstat(descriptorPath(s.root, layer.Manifest, index)); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	recovery, err := readRecoveryEntry(s.root, recoveryID)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		if existing != "" && existing != recovery.Backing {
			return fmt.Errorf("recovery record differs from existing layer reference")
		}
		backing, err := blobPath(s.root, recovery.Backing.String())
		if err != nil {
			return err
		}
		if _, err := backingFile(backing); err != nil {
			return fmt.Errorf("recover layer backing: %w", err)
		}
		layer.Backing, layer.Recovery = recovery.Backing, recovery.Envelope
	} else if existing != "" {
		return fmt.Errorf("cached layer has no recovery record")
	}
	// All CRI pulls share these slots. Wait after the cache check and recovery
	// lock so cache hits and duplicate requests leave slots available.
	if s.layerSlots != nil {
		select {
		case s.layerSlots <- struct{}{}:
			defer func() { <-s.layerSlots }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.worker.prepare(ctx, layer, recoveryID)
}

func validWorkerDigest(d digest.Digest) bool {
	return d.Validate() == nil && d.Algorithm() == digest.SHA256
}

func (s *imageService) ImageStatus(ctx context.Context, req *cri.ImageStatusRequest) (*cri.ImageStatusResponse, error) {
	snapshotter, err := s.requestSnapshotter(ctx, req.GetImage(), nil)
	if err != nil {
		return nil, err
	}
	result, err := s.backend.ImageStatus(ctx, req)
	if err != nil || result.GetImage() == nil {
		return result, err
	}
	if snapshotter != s.snapshotter {
		return s.nativeImageStatus(ctx, snapshotter, result)
	}
	return s.confidentialImageStatus(ctx, req.GetImage(), result), nil
}

func (s *imageService) confidentialImageStatus(ctx context.Context, spec *cri.ImageSpec, result *cri.ImageStatusResponse) *cri.ImageStatusResponse {
	image := result.GetImage()
	name := spec.GetImage()
	names := []string{name}
	if name == image.Id || strings.HasPrefix(strings.TrimPrefix(image.Id, "sha256:"), name) {
		// CRI also accepts config IDs and their prefixes. A config ID
		// can identify more than one manifest, so check every repo digest.
		names = image.RepoDigests
		if len(names) == 0 {
			names = []string{image.Id}
		}
	} else if ref, err := docker.ParseDockerRef(name); err == nil {
		names[0] = ref.String()
	}
	for _, name := range names {
		if err := s.ensureReady(ctx, name, image.Id); err != nil {
			return &cri.ImageStatusResponse{}
		}
	}
	return result
}

func (s *imageService) nativeImageStatus(ctx context.Context, snapshotter string, result *cri.ImageStatusResponse) (*cri.ImageStatusResponse, error) {
	ctx = namespaces.WithNamespace(ctx, "k8s.io")
	id := result.GetImage().GetId()
	store := s.client.ContentStore()
	info, err := store.Info(ctx, digest.Digest(id))
	if errdefs.IsNotFound(err) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	// Stock CRI reports a single image ID even when only the confidential
	// snapshot is present. Ordinary images keep stock ImageStatus behavior.
	if info.Labels["containerd.io/gc.ref.snapshot."+s.snapshotter] == "" {
		return result, nil
	}
	if snapshotter == "" {
		return &cri.ImageStatusResponse{}, nil
	}
	img, err := s.client.GetImage(ctx, id)
	if err != nil {
		return nil, err
	}
	unpacked, err := img.IsUnpacked(ctx, snapshotter)
	if err != nil || unpacked {
		return result, err
	}
	// containerd can also create a native snapshot from a complete local
	// import. Test that path without fetching or unpacking anything here.
	available, _, _, missing, err := images.Check(ctx, store, img.Target(), platforms.Default())
	if err != nil {
		return nil, err
	}
	if !available || len(missing) != 0 {
		return &cri.ImageStatusResponse{}, nil
	}
	return result, nil
}

// Route using the snapshotter containerd uses to create the workload.
func (s *imageService) requestSnapshotter(ctx context.Context, image *cri.ImageSpec, sandbox *cri.PodSandboxConfig) (string, error) {
	response, err := s.runtime.Status(ctx, &cri.StatusRequest{Verbose: true})
	if err != nil {
		return "", err
	}
	var config struct {
		Containerd struct {
			DefaultRuntimeName string `json:"defaultRuntimeName"`
			Runtimes           map[string]struct {
				Snapshotter string `json:"snapshotter"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	if err := json.Unmarshal([]byte(response.GetInfo()["config"]), &config); err != nil {
		return "", status.Errorf(codes.Internal, "decode containerd runtime configuration: %v", err)
	}
	handler := image.GetRuntimeHandler()
	if handler == "" {
		for _, legacy := range []string{image.GetAnnotations()[legacyRuntimeHandler], sandbox.GetAnnotations()[legacyRuntimeHandler]} {
			if legacy != "" && config.Containerd.Runtimes[legacy].Snapshotter == s.snapshotter {
				return "", status.Error(codes.FailedPrecondition, "confidential image requests require ImageSpec.runtime_handler; enable RuntimeClassInImageCriApi")
			}
		}
		handler = config.Containerd.DefaultRuntimeName
	}
	runtime, ok := config.Containerd.Runtimes[handler]
	if !ok {
		return "", nil
	}
	if runtime.Snapshotter == "" {
		return s.defaultSnapshotter, nil
	}
	return runtime.Snapshotter, nil
}

func (s *imageService) ListImages(ctx context.Context, req *cri.ListImagesRequest) (*cri.ListImagesResponse, error) {
	return s.backend.ListImages(ctx, req)
}

func (s *imageService) StreamImages(req *cri.StreamImagesRequest, out grpc.ServerStreamingServer[cri.StreamImagesResponse]) error {
	in, err := s.backend.StreamImages(out.Context(), req)
	if err != nil {
		return err
	}
	for {
		item, err := in.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := out.Send(item); err != nil {
			return err
		}
	}
}

func (s *imageService) RemoveImage(ctx context.Context, req *cri.RemoveImageRequest) (*cri.RemoveImageResponse, error) {
	return s.backend.RemoveImage(ctx, req)
}

func (s *imageService) ImageFsInfo(ctx context.Context, req *cri.ImageFsInfoRequest) (*cri.ImageFsInfoResponse, error) {
	return s.backend.ImageFsInfo(ctx, req)
}

// images.Manifest resolves the platform-specific manifest but returns only its
// decoded body. Record the descriptor it read to retain the original digest.
type manifestProvider struct {
	content.Provider
	digest digest.Digest
}

func (p *manifestProvider) ReaderAt(ctx context.Context, desc ocispec.Descriptor) (content.ReaderAt, error) {
	r, err := p.Provider.ReaderAt(ctx, desc)
	if err == nil && images.IsManifestType(desc.MediaType) {
		p.digest = desc.Digest
	}
	return r, err
}

func (s *imageService) ensureReady(ctx context.Context, name, imageID string) error {
	ctx = namespaces.WithNamespace(ctx, "k8s.io")
	img, err := s.client.GetImage(ctx, name)
	if err != nil {
		return err
	}
	provider := &manifestProvider{Provider: s.client.ContentStore()}
	manifest, err := images.Manifest(ctx, provider, img.Target(), platforms.Default())
	if err != nil {
		return err
	}
	if manifest.Config.Digest.String() != imageID || provider.digest.Validate() != nil || provider.digest.Algorithm() != digest.SHA256 {
		return fmt.Errorf("image reference changed or has an invalid manifest digest")
	}
	diffs, err := images.RootFS(ctx, s.client.ContentStore(), manifest.Config)
	if err != nil {
		return err
	}
	if len(diffs) == 0 || len(diffs) != len(manifest.Layers) {
		return fmt.Errorf("expected matching non-empty manifest layers and DiffIDs")
	}
	return s.verifySnapshots(ctx, manifest, provider.digest, diffs)
}

func (s *imageService) verifySnapshots(ctx context.Context, manifest ocispec.Manifest, manifestDigest digest.Digest, diffs []digest.Digest) error {
	chains := identity.ChainIDs(slices.Clone(diffs))
	sn := s.client.SnapshotService(s.snapshotter)
	var parent string
	for i, chain := range chains {
		info, err := sn.Stat(ctx, chain.String())
		if err != nil {
			return err
		}
		if info.Kind != snapshots.KindCommitted || info.Parent != parent {
			return fmt.Errorf("layer %d is not committed to the expected parent", i)
		}
		parent = chain.String()
		backing, err := digest.Parse(info.Labels[blobLabel])
		if err != nil || backing.Algorithm() != digest.SHA256 {
			return fmt.Errorf("layer %d has no valid confidential backing reference", i)
		}
		descPath := descriptorPath(s.root, manifestDigest, i)
		raw, err := readSignedLayer(descPath)
		if err != nil {
			return err
		}
		desc, err := decodeLayer(raw, s.key)
		if err != nil {
			return err
		}
		if desc.Manifest != manifestDigest || desc.Config != manifest.Config.Digest || desc.Layer != manifest.Layers[i].Digest ||
			desc.ChainID != chain || desc.DiffID != diffs[i] || desc.Index != i || desc.Count != len(diffs) || desc.Blob != backing {
			return fmt.Errorf("layer %d descriptor differs from manifest or snapshot", i)
		}
		path, err := blobPath(s.root, desc.Blob.String())
		if err != nil {
			return err
		}
		file, err := backingFile(path)
		if err != nil {
			return err
		}
		if file.Size() != desc.Size {
			return fmt.Errorf("layer %d backing size differs from signed size", i)
		}
	}
	return nil
}
