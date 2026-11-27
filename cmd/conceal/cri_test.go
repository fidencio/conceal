// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type runtimeStatusClient struct {
	cri.RuntimeServiceClient
}

func (runtimeStatusClient) Status(_ context.Context, req *cri.StatusRequest, _ ...grpc.CallOption) (*cri.StatusResponse, error) {
	response := &cri.StatusResponse{}
	if req.GetVerbose() {
		response.Info = map[string]string{"config": `{
			"containerd": {
				"defaultRuntimeName": "default-handler",
				"runtimes": {
					"default-handler": {"snapshotter": "overlayfs"},
					"alternate-handler": {"snapshotter": "btrfs"},
					"inherited-handler": {"snapshotter": ""},
					"gpu-snp": {"snapshotter": "conceal"},
					"gpu-tdx": {"snapshotter": "conceal"},
					"confidential": {"snapshotter": "erofs"}
				}
			}
		}`}
	}
	return response, nil
}

func TestRequestSnapshotter(t *testing.T) {
	service := &imageService{runtime: runtimeStatusClient{}, defaultSnapshotter: "native", snapshotter: "conceal"}
	for _, test := range []struct {
		name    string
		handler string
		want    string
	}{
		{name: "default runtime", want: "overlayfs"},
		{name: "explicit override", handler: "alternate-handler", want: "btrfs"},
		{name: "inherited snapshotter", handler: "inherited-handler", want: "native"},
		{name: "unknown runtime", handler: "unknown-handler"},
		{name: "Conceal runtime", handler: "gpu-snp", want: "conceal"},
		{name: "second Conceal runtime", handler: "gpu-tdx", want: "conceal"},
		{name: "ordinary runtime named confidential", handler: "confidential", want: "erofs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := service.requestSnapshotter(t.Context(), &cri.ImageSpec{RuntimeHandler: test.handler}, nil)
			if err != nil || got != test.want {
				t.Fatalf("snapshotter for handler %q = %q, %v; want %q", test.handler, got, err, test.want)
			}
		})
	}
}

type pullRecordingClient struct {
	cri.ImageServiceClient
	request *cri.PullImageRequest
}

func (c *pullRecordingClient) PullImage(_ context.Context, req *cri.PullImageRequest, _ ...grpc.CallOption) (*cri.PullImageResponse, error) {
	c.request = req
	return &cri.PullImageResponse{ImageRef: "upstream-image"}, nil
}

func TestPullImageSnapshotterRouting(t *testing.T) {
	for _, test := range []struct {
		name    string
		handler string
		legacy  string
		code    codes.Code
	}{
		{name: "default runtime"},
		{name: "third-party snapshotter", handler: "alternate-handler"},
		{name: "ordinary runtime named confidential", handler: "confidential"},
		{name: "legacy ordinary runtime", legacy: "alternate-handler"},
		{name: "Conceal runtime", handler: "gpu-snp", code: codes.InvalidArgument},
		{name: "second Conceal runtime", handler: "gpu-tdx", code: codes.InvalidArgument},
		{name: "legacy Conceal runtime", legacy: "gpu-tdx", code: codes.FailedPrecondition},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := &pullRecordingClient{}
			service := &imageService{backend: upstream, runtime: runtimeStatusClient{}, defaultSnapshotter: "native", snapshotter: "conceal"}
			// An invalid reference distinguishes local validation from forwarding unchanged.
			req := &cri.PullImageRequest{
				Image: &cri.ImageSpec{Image: "invalid ref", RuntimeHandler: test.handler},
				Auth:  &cri.AuthConfig{Username: "example"},
				SandboxConfig: &cri.PodSandboxConfig{
					Annotations: map[string]string{legacyRuntimeHandler: test.legacy},
				},
			}
			result, err := service.PullImage(t.Context(), req)
			if status.Code(err) != test.code {
				t.Fatalf("PullImage returned %v, want %v", err, test.code)
			}
			if test.code == codes.OK {
				if upstream.request != req || result.GetImageRef() != "upstream-image" {
					t.Fatal("expected the original request and upstream response")
				}
			} else if upstream.request != nil {
				t.Fatal("Conceal pull reached the upstream image service")
			}
		})
	}
}

type stagingTransport func(*http.Request) (*http.Response, error)

func (f stagingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func stagingImage(name string) imageResolution {
	image := imageResolution{Manifest: digest.FromString(name), Metadata: [][]byte{nil}}
	for i := range 4 {
		diff := digest.FromString(name + string(rune('a'+i)))
		image.Layers = append(image.Layers, ocispec.Descriptor{Digest: diff})
		image.DiffIDs = append(image.DiffIDs, diff)
		image.RecoveryIDs = append(image.RecoveryIDs, diff)
	}
	return image
}

func TestLayerStagingLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 8)
		transport := stagingTransport(func(req *http.Request) (*http.Response, error) {
			started <- struct{}{}
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		root := t.TempDir()
		worker, err := newPreparationClient(root, "https://worker.example/prepare",
			&http.Client{Transport: transport}, nil)
		if err != nil {
			t.Fatal(err)
		}
		service := &imageService{root: root, worker: worker, layerSlots: make(chan struct{}, 3)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		results := make(chan error, 2)
		go func() { results <- service.stageLayers(ctx, "example/a", stagingImage("a")) }()
		synctest.Wait()
		if got := len(started); got != 3 {
			t.Fatalf("one pull started %d layer requests, want 3", got)
		}
		go func() { results <- service.stageLayers(ctx, "example/b", stagingImage("b")) }()
		synctest.Wait()
		if got := len(started); got != 3 {
			t.Fatalf("two pulls started %d layer requests, want 3 total", got)
		}
		cancel()
		for range 2 {
			if err := <-results; !errors.Is(err, context.Canceled) {
				t.Fatalf("staging error = %v, want cancellation", err)
			}
		}
		if len(service.layerSlots) != 0 || len(started) != 3 {
			t.Fatal("canceled pulls leaked slots or started additional preparations")
		}
	})
}

func TestLayerStagingCancelsSiblingsOnFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fail := make(chan struct{})
		started := make(chan struct{}, 4)
		transport := stagingTransport(func(req *http.Request) (*http.Response, error) {
			started <- struct{}{}
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-fail:
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			}
		})
		root := t.TempDir()
		worker, err := newPreparationClient(root, "https://worker.example/prepare",
			&http.Client{Transport: transport}, nil)
		if err != nil {
			t.Fatal(err)
		}
		service := &imageService{root: root, worker: worker, layerSlots: make(chan struct{}, 2)}
		result := make(chan error, 1)
		go func() { result <- service.stageLayers(t.Context(), "example/a", stagingImage("a")) }()
		synctest.Wait()
		if got := len(started); got != 2 {
			t.Fatalf("started %d layer requests, want 2", got)
		}
		fail <- struct{}{}
		if err := <-result; !errors.Is(err, workerBusy) {
			t.Fatalf("staging error = %v, want worker failure", err)
		}
		if len(service.layerSlots) != 0 || len(started) != 2 {
			t.Fatal("failed pull leaked slots or started additional preparations")
		}
	})
}
