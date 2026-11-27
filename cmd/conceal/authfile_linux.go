// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Keep the auth.json in anonymous guest memory. Skopeo is started as the
// same guest user and opens this descriptor through the worker's proc entry.
func memoryAuthFile(data []byte) (string, func(), error) {
	fd, err := unix.MemfdCreate("conceal-registry-auth", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return "", nil, fmt.Errorf("open anonymous registry credentials: %w", err)
	}
	file := os.NewFile(uintptr(fd), "registry auth")
	closeFile := func() { _ = file.Close() }
	if _, err := file.Write(data); err != nil {
		closeFile()
		return "", nil, err
	}
	_, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW)
	if err != nil {
		closeFile()
		return "", nil, fmt.Errorf("seal anonymous registry credentials: %w", err)
	}
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), closeFile, nil
}
