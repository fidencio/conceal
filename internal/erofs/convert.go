/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

// Adapted from github.com/containerd/containerd/v2 v2.3.7, internal/erofsutils/mount.go.
// The layer UUID comes from plugins/diff/erofs/differ.go at the same revision.
package erofs

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/containerd/log"
	"github.com/google/uuid"
	"github.com/opencontainers/go-digest"
)

func ConvertLayer(ctx context.Context, r io.Reader, path string, layer digest.Digest) error {
	id := uuid.NewSHA1(uuid.NameSpaceURL, []byte("erofs:blobs/"+layer))
	return ConvertTarErofs(ctx, r, path, id.String(), AddDefaultMkfsOpts(nil))
}

func ConvertTarErofs(ctx context.Context, r io.Reader, layerPath, uuid string, mkfsExtraOpts []string) error {
	args := append([]string{"--tar=f", "--aufs", "--quiet", "-Enoinline_data"}, mkfsExtraOpts...)
	if uuid != "" {
		args = append(args, []string{"-U", uuid}...)
	}
	args = append(args, layerPath)
	cmd := exec.CommandContext(ctx, "mkfs.erofs", args...)
	cmd.Stdin = r
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("erofs apply failed: %s: %w", out, err)
	}
	log.G(ctx).Debugf("running %s %s %v", cmd.Path, cmd.Args, string(out))
	return nil
}

func AddDefaultMkfsOpts(mkfsExtraOpts []string) []string {
	// Check if -b argument is already present
	for _, opt := range mkfsExtraOpts {
		if strings.HasPrefix(opt, "-b") {
			return mkfsExtraOpts
		}
	}

	// Default to a 4K block size so images mount on any page size.
	return append([]string{"-b4096"}, mkfsExtraOpts...)
}
