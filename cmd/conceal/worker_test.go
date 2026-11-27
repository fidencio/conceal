// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
)

func TestWorkerPreparationConcurrency(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the Linux guest's Skopeo policy and subprocess environment")
	}
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("ENTRY_LOG", filepath.Join(root, "entered"))
	t.Setenv("RELEASE_FILE", filepath.Join(root, "release"))
	if err := os.Mkdir(filepath.Join(root, "containers"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "containers", "policy.json"),
		[]byte(`{"default":[{"type":"insecureAcceptAnything"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	skopeo := filepath.Join(root, "skopeo")
	if err := os.WriteFile(skopeo, []byte(`#!/bin/sh
printf 'entered\n' >> "$ENTRY_LOG"
while [ ! -e "$RELEASE_FILE" ]; do sleep 0.02; done
exit 1
`), 0700); err != nil {
		t.Fatal(err)
	}

	w := &worker{
		registry: "registry.example", skopeo: skopeo, root: root,
		preparationSlots: make(chan struct{}, 2),
	}
	d := digest.FromString("fixture")
	input, err := json.Marshal(layerRequest{Image: "registry.example/test:v1", Manifest: d, Layer: d, ChainID: d})
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	request := func(ctx context.Context) <-chan int {
		result := make(chan int, 1)
		go func() {
			recorder := httptest.NewRecorder()
			w.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", bytes.NewReader(input)))
			result <- recorder.Code
		}()
		return result
	}
	started := func() int {
		data, _ := os.ReadFile(filepath.Join(root, "entered"))
		return bytes.Count(data, []byte("entered\n"))
	}
	expect := func(result <-chan int, code int) {
		t.Helper()
		select {
		case got := <-result:
			if got != code {
				t.Fatalf("status %d, want %d", got, code)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for preparation request")
		}
	}

	first, second := request(ctx), request(ctx)
	for started() < 2 {
		select {
		case <-ctx.Done():
			t.Fatal("two preparations did not run concurrently")
		case <-time.After(10 * time.Millisecond):
		}
	}
	waiting, cancel := context.WithCancel(ctx)
	defer cancel()
	third := request(waiting)
	select {
	case <-third:
		t.Fatal("third request returned while both slots were held")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	expect(third, http.StatusOK)
	if count := started(); count != 2 {
		t.Fatalf("%d preparations entered the worker, want 2", count)
	}

	if err := os.WriteFile(filepath.Join(root, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	expect(first, http.StatusBadGateway)
	expect(second, http.StatusBadGateway)
	expect(request(ctx), http.StatusBadGateway)
	if count := started(); count != 3 {
		t.Fatalf("%d preparations entered the worker after release, want 3", count)
	}
}
