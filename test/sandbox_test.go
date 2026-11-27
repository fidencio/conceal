// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"os"
	goruntime "runtime"
	"testing"

	sandbox "github.com/containerd/containerd/api/runtime/sandbox/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/ttrpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// This controller exercises stock containerd's Sandbox API path without
// starting a workload process or requiring a Kata Containers VM for the CRI smoke test.
type smokeSandbox struct {
	sandbox.UnimplementedSandboxServer
}

func (*smokeSandbox) CreateSandbox(context.Context, *sandbox.CreateSandboxRequest) (*sandbox.CreateSandboxResponse, error) {
	return &sandbox.CreateSandboxResponse{}, nil
}

func (*smokeSandbox) StartSandbox(context.Context, *sandbox.StartSandboxRequest) (*sandbox.StartSandboxResponse, error) {
	return &sandbox.StartSandboxResponse{Pid: uint32(os.Getpid()), CreatedAt: timestamppb.Now()}, nil
}

func (*smokeSandbox) SandboxStatus(_ context.Context, req *sandbox.SandboxStatusRequest) (*sandbox.SandboxStatusResponse, error) {
	return &sandbox.SandboxStatusResponse{
		SandboxID: req.GetSandboxID(), Pid: uint32(os.Getpid()), State: "SANDBOX_READY", CreatedAt: timestamppb.Now(),
	}, nil
}

func (*smokeSandbox) Platform(context.Context, *sandbox.PlatformRequest) (*sandbox.PlatformResponse, error) {
	return &sandbox.PlatformResponse{Platform: &types.Platform{OS: goruntime.GOOS, Architecture: goruntime.GOARCH}}, nil
}

func (*smokeSandbox) WaitSandbox(ctx context.Context, _ *sandbox.WaitSandboxRequest) (*sandbox.WaitSandboxResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestLocalSandboxController(t *testing.T) {
	socket := os.Getenv("CONFIDENTIAL_LOCAL_SANDBOX_SOCKET")
	if socket == "" {
		t.Skip("run local-smoke.sh for the Linux integration")
	}
	listener, err := net.Listen("unix", socket)
	must(t, err)
	defer listener.Close()
	server, err := ttrpc.NewServer()
	must(t, err)
	sandbox.RegisterTTRPCSandboxService(server, &smokeSandbox{})
	must(t, server.Serve(context.Background(), listener))
}
