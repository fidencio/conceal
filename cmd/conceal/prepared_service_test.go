// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
)

func TestPreparedServiceOfflineRestartAndLifetime(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	sn, err := newSnapshotter(root, 4096)
	must(t, err)
	for _, dir := range []string{"prepared-images", "prepared-containers"} {
		must(t, os.MkdirAll(filepath.Join(root, dir), 0700))
	}
	s := &preparedService{root: root, key: public, sn: sn} // No worker or containerd exists.
	manifest, diff := digest.FromString("manifest"), digest.FromString("diff")
	blob := bytes.Repeat([]byte{42}, 8192)
	blobID := digest.FromBytes(blob)
	must(t, os.WriteFile(filepath.Join(root, "blobs", blobID.Encoded()), blob, 0400))
	must(t, os.WriteFile(filepath.Join(root, "refs", diff.Encoded()), []byte(blobID.String()), 0400))
	_, err = sn.Prepare(ctx, "import", "", snapshots.WithLabels(map[string]string{refLabel: diff.String()}))
	if !errdefs.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	desc := layerDescriptor{Version: 1, Manifest: manifest, Layer: digest.FromString("layer"), ChainID: diff, Blob: blobID, KeyRef: fixtureKeyPrefix + diff.String(), Size: 8192,
		preparedLayer: preparedLayer{DiffID: diff, Config: digest.FromString("config"), Count: 1, Verity: verityInfo{DataBlocks: 1, Root: strings.Repeat("0", 64), Salt: strings.Repeat("1", 64)}}}
	envelope, err := signLayer(private, desc)
	must(t, err)
	var legacy signedLayer
	must(t, json.Unmarshal(envelope, &legacy))
	if !ed25519.Verify(public, append([]byte("conceal/layer/v1\x00"), legacy.Payload...), legacy.Signature) {
		t.Fatal("descriptor does not use the Conceal signing domain")
	}
	legacy.Signature = ed25519.Sign(private, append([]byte("confidential-snapshotter/layer/v1\x00"), legacy.Payload...))
	legacyEnvelope, err := json.Marshal(legacy)
	must(t, err)
	if _, err := decodeLayer(legacyEnvelope, public); err == nil {
		t.Fatal("legacy descriptor domain was accepted")
	}
	path := descriptorPath(root, manifest, 0)
	must(t, os.MkdirAll(filepath.Dir(path), 0700))
	must(t, os.WriteFile(path, envelope, 0400))
	record := preparedRecord{Image: preparedImage{ID: manifest.Encoded(), Reference: "example.com/image@" + manifest.String(), Tags: []string{"example.com/image:latest"}}, DiffIDs: []digest.Digest{diff}}
	must(t, s.writeRecord(record))
	a, err := s.handle(ctx, preparedRequest{Operation: "prepare", Image: record.Image.Reference, ContainerID: strings.Repeat("a", 64)})
	must(t, err)
	must(t, sn.Close())
	sn, err = newSnapshotter(root, 4096)
	must(t, err)
	defer sn.Close()
	s.sn = sn
	restored, err := s.handle(ctx, preparedRequest{Operation: "prepare", Image: record.Image.ID, ContainerID: strings.Repeat("a", 64)})
	must(t, err)
	if restored.Mounts[1].Source != a.Mounts[1].Source {
		t.Fatal("retry replaced the container upper")
	}
	b, err := s.handle(ctx, preparedRequest{Operation: "prepare", Image: record.Image.ID, ContainerID: strings.Repeat("b", 64)})
	must(t, err)
	if b.Mounts[0].Source != a.Mounts[0].Source || b.Mounts[1].Source == a.Mounts[1].Source {
		t.Fatal("expected shared lowers and private uppers")
	}
	if _, err := s.handle(ctx, preparedRequest{Operation: "remove", Image: record.Image.ID}); err == nil {
		t.Fatal("removed an in-use image")
	}
	must(t, os.Rename(path, path+".missing"))
	status, err := s.handle(ctx, preparedRequest{Operation: "status", Image: record.Image.ID})
	must(t, err)
	if status.Image != nil {
		t.Fatal("reported an image ready without its descriptor")
	}
	if _, err := s.handle(ctx, preparedRequest{Operation: "prepare", Image: record.Image.ID, ContainerID: strings.Repeat("c", 64)}); err == nil {
		t.Fatal("created without descriptor")
	}
	must(t, os.Rename(path+".missing", path))
	for _, id := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		_, err := s.handle(ctx, preparedRequest{Operation: "release", ContainerID: id})
		must(t, err)
	}
	if _, err := os.Stat(a.Mounts[1].Source); !os.IsNotExist(err) {
		t.Fatal("released upper remains")
	}
	_, err = s.handle(ctx, preparedRequest{Operation: "remove", Image: record.Image.ID})
	must(t, err)
	_, err = s.handle(ctx, preparedRequest{Operation: "remove", Image: record.Image.ID})
	must(t, err)
	if _, err := os.Stat(a.Mounts[0].Source); err != nil {
		t.Fatal("image removal unexpectedly deleted retained lower backing")
	}
	if _, err := s.handle(ctx, preparedRequest{Operation: "release", ContainerID: "../escape"}); err == nil {
		t.Fatal("accepted an invalid container ID")
	}
}
