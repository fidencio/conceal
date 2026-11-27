// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/go-dmverity/pkg/verity"
)

func TestEROFSVerityContainerdReader(t *testing.T) {
	for _, tool := range []string{"mkfs.erofs", "veritysetup"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is required", tool)
		}
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "rootfs")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "marker"), []byte(strings.Repeat("conceal-verification\n", 4096)), 0600); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(dir, "layer.erofs")
	if _, err := commandOutput(t.Context(), "mkfs.erofs", image, src); err != nil {
		t.Fatal(err)
	}
	info, err := appendVerity(t.Context(), image, filepath.Join(dir, "layer.tree"), strings.Repeat("0", 64), true)
	if err != nil {
		t.Fatal(err)
	}
	root, err := hex.DecodeString(info.Root)
	if err != nil {
		t.Fatal(err)
	}
	// Same library and superblock offset as containerd's EROFS mount handler.
	verify := func(path string) error {
		return verity.Verify(&verity.Params{HashAreaOffset: uint64(info.DataBlocks * verityBlockSize)}, path, path, root)
	}
	if err := verify(image); err != nil {
		t.Fatalf("containerd dm-verity reader rejected the inner payload: %v", err)
	}
	data, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	data[verityBlockSize] ^= 1
	changed := filepath.Join(dir, "changed.erofs")
	if err := os.WriteFile(changed, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(changed); err == nil {
		t.Fatal("containerd dm-verity reader accepted a modified EROFS block")
	}
}
