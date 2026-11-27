// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	docker "github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func (s *imageService) registerImage(ctx context.Context, ref docker.Named, image imageResolution) (string, error) {
	ancestry, manifest, err := registrationMetadata(ref, image)
	if err != nil {
		return "", err
	}

	ctx = namespaces.WithNamespace(ctx, "k8s.io")
	ctx, done, err := s.client.WithLease(ctx)
	if err != nil {
		return "", err
	}
	defer done(context.WithoutCancel(ctx))

	chainIDs := identity.ChainIDs(slices.Clone(image.DiffIDs))
	sn := s.client.SnapshotService(s.snapshotter)
	var parent string
	for _, chain := range chainIDs {
		// The remote snapshotter publishes the staged backing and returns
		// AlreadyExists. An active snapshot is never a valid image layer.
		key := "confidential-import-" + rand.Text()
		_, err := sn.Prepare(ctx, key, parent, snapshots.WithLabels(map[string]string{refLabel: chain.String()}))
		if err == nil {
			_ = sn.Remove(context.WithoutCancel(ctx), key)
			return "", fmt.Errorf("snapshotter created an active snapshot for %s", chain)
		}
		if !errdefs.IsAlreadyExists(err) {
			return "", err
		}
		parent = chain.String()
	}
	if err := s.verifySnapshots(ctx, manifest, image.Manifest, image.DiffIDs); err != nil {
		return "", err
	}
	store := s.client.ContentStore()
	if err := recordMetadata(ctx, store, manifest.Config, image.Config, "containerd.io/gc.ref.snapshot."+s.snapshotter, parent); err != nil {
		return "", err
	}
	child := manifest.Config.Digest
	for i := len(ancestry) - 1; i >= 0; i-- {
		if err := recordMetadata(ctx, store, ancestry[i], image.Metadata[i], "containerd.io/gc.ref.content.confidential-"+child.Encoded(), child.String()); err != nil {
			return "", err
		}
		child = ancestry[i].Digest
	}

	target := ancestry[0]
	// Let containerd's CRI image event handler create its config-ID entry and
	// apply the configured management and pin labels.
	names := []string{ref.String()}
	canonical := ref.Name() + "@" + target.Digest.String()
	if canonical != ref.String() {
		names = append([]string{canonical}, names...)
	}
	for _, name := range names {
		entry := images.Image{Name: name, Target: target}
		store := s.client.ImageService()
		if _, err := store.Create(ctx, entry); errdefs.IsAlreadyExists(err) {
			if _, err := store.Update(ctx, entry, "target"); err != nil {
				return "", err
			}
		} else if err != nil {
			return "", err
		}
	}
	id := manifest.Config.Digest.String()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		status, err := s.backend.ImageStatus(wait, &cri.ImageStatusRequest{Image: &cri.ImageSpec{Image: ref.String()}})
		if err != nil {
			return "", err
		}
		if status.GetImage().GetId() == id {
			return id, nil
		}
		select {
		case <-wait.Done():
			return "", fmt.Errorf("wait for CRI to index the locally registered image: %w", wait.Err())
		case <-tick.C:
		}
	}
}

func registrationMetadata(ref docker.Named, image imageResolution) ([]ocispec.Descriptor, ocispec.Manifest, error) {
	var manifest ocispec.Manifest
	if len(image.Metadata) == 0 || len(image.Metadata) > 8 {
		return nil, manifest, fmt.Errorf("invalid manifest ancestry")
	}
	descriptors := make([]ocispec.Descriptor, len(image.Metadata))
	last := len(descriptors) - 1
	for i, raw := range image.Metadata {
		var header struct {
			MediaType string `json:"mediaType"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, manifest, err
		}
		if header.MediaType == "" {
			header.MediaType = ocispec.MediaTypeImageIndex
			if i == last {
				header.MediaType = ocispec.MediaTypeImageManifest
			}
		}
		descriptors[i] = ocispec.Descriptor{MediaType: header.MediaType, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	}
	if canonical, ok := ref.(docker.Canonical); ok && canonical.Digest() != descriptors[0].Digest {
		return nil, manifest, fmt.Errorf("metadata does not match requested digest")
	}
	for i := range last {
		var index ocispec.Index
		if !images.IsIndexType(descriptors[i].MediaType) || json.Unmarshal(image.Metadata[i], &index) != nil ||
			!slices.ContainsFunc(index.Manifests, func(m ocispec.Descriptor) bool {
				next := descriptors[i+1]
				return m.Digest == next.Digest && m.Size == next.Size && m.MediaType == next.MediaType
			}) {
			return nil, manifest, fmt.Errorf("invalid manifest ancestry at index %d", i)
		}
	}
	if !images.IsManifestType(descriptors[last].MediaType) || descriptors[last].Digest != image.Manifest ||
		json.Unmarshal(image.Metadata[last], &manifest) != nil || manifest.SchemaVersion != 2 ||
		manifest.Config.Digest != digest.FromBytes(image.Config) || manifest.Config.Size != int64(len(image.Config)) ||
		len(manifest.Layers) != len(image.Layers) {
		return nil, manifest, fmt.Errorf("metadata does not match the prepared image")
	}
	var cfg ocispec.Image
	if json.Unmarshal(image.Config, &cfg) != nil || cfg.RootFS.Type != "layers" || !slices.Equal(cfg.RootFS.DiffIDs, image.DiffIDs) {
		return nil, manifest, fmt.Errorf("image config differs from the prepared layer chain")
	}
	return descriptors, manifest, nil
}

func recordMetadata(ctx context.Context, store content.Store, desc ocispec.Descriptor, raw []byte, label, value string) error {
	if err := content.WriteBlob(ctx, store, "confidential-metadata-"+desc.Digest.String(), bytes.NewReader(raw), desc,
		content.WithLabels(map[string]string{label: value})); err != nil {
		return err
	}
	// WriteBlob also succeeds when the blob already exists. Keep the GC
	// reference in that case, including when migrating previously pulled images.
	_, err := store.Update(ctx, content.Info{Digest: desc.Digest, Labels: map[string]string{label: value}}, "labels."+label)
	return err
}
