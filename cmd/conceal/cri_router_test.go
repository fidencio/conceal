// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type routerRuntime struct{ cri.RuntimeServiceClient }

func (routerRuntime) Status(context.Context, *cri.StatusRequest, ...grpc.CallOption) (*cri.StatusResponse, error) {
	return &cri.StatusResponse{Info: map[string]string{"config": `{"containerd":{"defaultRuntimeName":"runc","runtimes":{"runc":{"snapshotter":"overlayfs"},"kata-concealer-tdx":{"snapshotter":"overlayfs"},"tenant-a":{"snapshotter":"conceal-a"},"tenant-b":{"snapshotter":"conceal-b"}}}}`}}, nil
}

type routerBackend struct {
	cri.ImageServiceClient
	name    string
	started chan struct{}
	release chan struct{}
}

func (b *routerBackend) PullImage(context.Context, *cri.PullImageRequest, ...grpc.CallOption) (*cri.PullImageResponse, error) {
	if b.started != nil {
		close(b.started)
	}
	if b.release != nil {
		<-b.release
	}
	return &cri.PullImageResponse{ImageRef: b.name}, nil
}
func (b *routerBackend) ImageStatus(context.Context, *cri.ImageStatusRequest, ...grpc.CallOption) (*cri.ImageStatusResponse, error) {
	return &cri.ImageStatusResponse{Image: &cri.Image{Id: b.name}}, nil
}

func routerFixture(t *testing.T) (*imageRouter, func(map[string]string)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "routes.json")
	write := func(routes map[string]string) {
		t.Helper()
		raw, err := json.Marshal(imageRoutes{Version: 1, Routes: routes})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	a, b := "/run/kata-conceal/conceal-a/images/images.sock", "/run/kata-conceal/conceal-b/images/images.sock"
	write(map[string]string{"conceal-a": a, "conceal-b": b})
	return &imageRouter{native: &routerBackend{name: "native"}, runtime: routerRuntime{}, configPath: path, defaultSnapshotter: "overlayfs",
		clients: map[string]cri.ImageServiceClient{a: &routerBackend{name: "a"}, b: &routerBackend{name: "b"}}}, write
}

func TestImageRouterInstallationIsolation(t *testing.T) {
	r, write := routerFixture(t)
	for handler, want := range map[string]string{"tenant-a": "a", "tenant-b": "b", "kata-concealer-tdx": "native", "": "native"} {
		req := &cri.PullImageRequest{Image: &cri.ImageSpec{Image: "quay.io/owner/workload:fixture", RuntimeHandler: handler}}
		got, err := r.PullImage(context.Background(), req)
		if err != nil || got.ImageRef != want {
			t.Fatalf("handler %s: %v, %v", handler, got, err)
		}
	}
	write(map[string]string{"conceal-b": "/run/kata-conceal/conceal-b/images/images.sock"})
	if _, err := r.ImageStatus(context.Background(), &cri.ImageStatusRequest{Image: &cri.ImageSpec{RuntimeHandler: "tenant-a"}}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("removed route fell back to native: %v", err)
	}
	got, err := r.ImageStatus(context.Background(), &cri.ImageStatusRequest{Image: &cri.ImageSpec{RuntimeHandler: "tenant-b"}})
	if err != nil || got.Image.Id != "b" {
		t.Fatalf("removing a broke b: %v", err)
	}
	if _, err := r.backend(context.Background(), &cri.ImageSpec{Annotations: map[string]string{legacyRuntimeHandler: "tenant-b"}}, nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("legacy confidential request accepted: %v", err)
	}
	if err := os.WriteFile(r.configPath, []byte(`{"version":99,"routes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.backend(context.Background(), &cri.ImageSpec{}, nil); status.Code(err) != codes.Unavailable {
		t.Fatal("malformed registry was accepted")
	}
}

func TestImageRouterSerializesSharedImagePublication(t *testing.T) {
	r, _ := routerFixture(t)
	a := &routerBackend{name: "a", started: make(chan struct{}), release: make(chan struct{})}
	b := &routerBackend{name: "b", started: make(chan struct{})}
	r.clients["/run/kata-conceal/conceal-a/images/images.sock"], r.clients["/run/kata-conceal/conceal-b/images/images.sock"] = a, b
	done := make(chan error, 2)
	pull := func(handler, image string) {
		_, err := r.PullImage(context.Background(), &cri.PullImageRequest{Image: &cri.ImageSpec{Image: image, RuntimeHandler: handler}})
		done <- err
	}
	go pull("tenant-a", "quay.io/owner/shared:fixture")
	select {
	case <-a.started:
	case <-time.After(time.Second):
		t.Fatal("first pull never started")
	}
	go pull("tenant-b", "quay.io/owner/shared:fixture")
	select {
	case <-b.started:
		t.Fatal("same-image publications were not serialized")
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := r.PullImage(context.Background(), &cri.PullImageRequest{Image: &cri.ImageSpec{Image: "quay.io/owner/unrelated:fixture"}}); err != nil {
		t.Fatal(err)
	}
	close(a.release)
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("pull did not complete")
		}
	}
}

func TestImageRouterRejectsRoutesOutsideOwnedSocketTree(t *testing.T) {
	r, write := routerFixture(t)
	for _, routes := range []map[string]string{{"conceal-a": "/run/containerd/containerd.sock"}, {"nydus": "/run/kata-conceal/nydus/images/images.sock"}, {"conceal-../escape": "/run/escape/images/images.sock"}} {
		write(routes)
		if _, err := loadImageRoutes(r.configPath); err == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
