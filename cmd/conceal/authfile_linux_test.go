// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRegistryCredentialsOnlyUseAnonymousMemory(t *testing.T) {
	credentials := []byte(`{"auths":{"registry.example":{"identitytoken":"test-only"}}}`)
	path, closeFile, err := memoryAuthFile(credentials)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFile)
	target, err := os.Readlink(path)
	if err != nil || !strings.HasPrefix(target, "/memfd:") {
		t.Fatalf("registry credentials have a filesystem path: %q, %v", target, err)
	}
	got, err := exec.CommandContext(t.Context(), "cat", path).Output()
	if err != nil || !bytes.Equal(got, credentials) {
		t.Fatalf("guest subprocess could not read registry credentials: %v", err)
	}
	closeFile()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("anonymous credentials remain accessible: %v", err)
	}
}
