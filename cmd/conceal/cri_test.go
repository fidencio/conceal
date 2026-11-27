// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"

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
