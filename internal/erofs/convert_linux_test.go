// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/plugins/content/local"
	containerderofs "github.com/containerd/containerd/v2/plugins/diff/erofs"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestConvertLayerMatchesContainerd(t *testing.T) {
	if _, err := exec.LookPath("mkfs.erofs"); err != nil {
		t.Skip("mkfs.erofs is required")
	}
	t.Setenv("SOURCE_DATE_EPOCH", "0")

	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	data := []byte("layer payload")
	if err := w.WriteHeader(&tar.Header{Name: "marker", Mode: 0644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteHeader(&tar.Header{Name: ".wh.removed", Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayer,
		Digest:    digest.FromBytes(archive.Bytes()),
		Size:      int64(archive.Len()),
	}
	dir := t.TempDir()
	store, err := local.NewStore(filepath.Join(dir, "content"))
	if err != nil {
		t.Fatal(err)
	}
	if err := content.WriteBlob(t.Context(), store, "test-layer", bytes.NewReader(archive.Bytes()), desc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".erofslayer"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	nativePath := filepath.Join(dir, "layer.erofs")
	differ := containerderofs.NewErofsDiffer(store)
	if _, err := differ.Apply(t.Context(), desc, []mount.Mount{{Type: "mkfs/erofs", Source: nativePath}}); err != nil {
		t.Fatal(err)
	}
	concealPath := filepath.Join(dir, "conceal.erofs")
	if err := ConvertLayer(t.Context(), bytes.NewReader(archive.Bytes()), concealPath, desc.Digest); err != nil {
		t.Fatal(err)
	}
	native, err := os.ReadFile(nativePath)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := os.ReadFile(concealPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(native, converted) {
		t.Fatalf("EROFS differs from containerd: got %s, want %s", digest.FromBytes(converted), digest.FromBytes(native))
	}
}
