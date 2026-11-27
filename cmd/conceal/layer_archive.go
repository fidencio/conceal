// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// Check the tar's logical size independently of the stream size. Sparse
// entries can represent much larger files than their encoded bytes.
func verifyLayerArchive(ctx context.Context, filename string, limit int64) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	archive := tar.NewReader(file)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("malformed layer tar: %w", err)
		}
		if !rootedArchivePath(header.Name) || header.Typeflag == tar.TypeLink && !rootedArchivePath(header.Linkname) {
			return fmt.Errorf("layer tar contains a path outside its root")
		}
		if header.Size < 0 || header.Size > limit {
			return fmt.Errorf("layer tar exceeds the logical layer size limit")
		}
		limit -= header.Size
	}
}

func rootedArchivePath(name string) bool {
	clean := path.Clean(name)
	return name != "" && !path.IsAbs(name) && clean != ".." && !strings.HasPrefix(clean, "../") && !strings.Contains("/"+name+"/", "/../")
}
