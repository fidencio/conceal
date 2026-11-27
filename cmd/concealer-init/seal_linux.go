// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func sealWithKey(ctx context.Context, args []string, input io.Reader) (result error) {
	if len(args) != 3 {
		return errors.New("usage: seal-with-key INPUT OUTPUT DIFFID")
	}
	var key [32]byte
	defer clear(key[:])
	if _, err := io.ReadFull(input, key[:]); err != nil {
		return fmt.Errorf("read sealing key: %w", err)
	}
	source, output := args[0], args[1]
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	const headerRoom = 32 * 1024 * 1024
	if !info.Mode().IsRegular() || info.Size() > math.MaxInt64-headerRoom {
		return errors.New("invalid EROFS backing")
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Truncate(info.Size()+headerRoom), file.Close()); err != nil {
		return err
	}
	crypt := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "cryptsetup", args...)
		cmd.Stdin = bytes.NewReader(key[:])
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("cryptsetup %s: %w", args[0], err)
		}
		return nil
	}
	if err := crypt("luksFormat", "--batch-mode", "--type", "luks2", "--pbkdf", "pbkdf2",
		"--pbkdf-force-iterations", "1000", "--key-file", "-", "--keyfile-size", "32", output); err != nil {
		return err
	}
	name := fmt.Sprintf("csnap-seal-%d", os.Getpid())
	if err := crypt("open", "--key-file", "-", "--keyfile-size", "32", output, name); err != nil {
		return err
	}
	clear(key[:])
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		result = errors.Join(result, command(cleanup, "cryptsetup", "close", name))
	}()
	return command(ctx, "dd", "if="+source, "of="+filepath.Join("/dev/mapper", name), "bs=1M", "conv=fsync", "status=none")
}
