// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	deviceapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

type registrationServer struct {
	deviceapi.UnimplementedRegistrationServer
	requests chan *deviceapi.RegisterRequest
}

func (s *registrationServer) Register(_ context.Context, request *deviceapi.RegisterRequest) (*deviceapi.Empty, error) {
	s.requests <- request
	return &deviceapi.Empty{}, nil
}

func TestDevicePluginSocketRecovery(t *testing.T) {
	// Use a short path to fit the Unix socket address on macOS as well as Linux.
	dir, err := os.MkdirTemp("/tmp", "concealer-socket-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "kubelet.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	kubelet := grpc.NewServer()
	defer kubelet.Stop()
	requests := make(chan *deviceapi.RegisterRequest, 2)
	deviceapi.RegisterRegistrationServer(kubelet, &registrationServer{requests: requests})
	go kubelet.Serve(listener)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const resource = "conceal.io/kvm"
	p := &plugin{paths: []string{"/dev/null", "/dev/zero"}}
	for attempt := range 2 {
		done := make(chan error, 1)
		go func() { done <- serve(ctx, dir, resource, p) }()
		var request *deviceapi.RegisterRequest
		select {
		case request = <-requests:
		case err := <-done:
			t.Fatalf("plugin exited before registering: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if request.ResourceName != resource || request.Version != deviceapi.Version {
			t.Fatalf("unexpected registration: %v", request)
		}

		socket := filepath.Join(dir, request.Endpoint)
		conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		client := deviceapi.NewDevicePluginClient(conn)
		watch, err := client.ListAndWatch(ctx, &deviceapi.Empty{})
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := watch.Recv()
		if err != nil {
			t.Fatal(err)
		}
		devices := snapshot.GetDevices()
		if len(devices) != 1 || devices[0].GetHealth() != deviceapi.Healthy {
			t.Fatalf("unexpected devices: %v", devices)
		}
		allocation, err := client.Allocate(ctx, &deviceapi.AllocateRequest{
			ContainerRequests: []*deviceapi.ContainerAllocateRequest{{DevicesIds: []string{devices[0].GetID()}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		responses := allocation.GetContainerResponses()
		if len(responses) != 1 || len(responses[0].GetDevices()) != len(p.paths) {
			t.Fatalf("unexpected allocation: %v", allocation)
		}
		for i, device := range responses[0].GetDevices() {
			if device.HostPath != p.paths[i] || device.ContainerPath != p.paths[i] || device.Permissions != "rw" {
				t.Fatalf("unexpected device: %v", device)
			}
		}

		if attempt == 0 {
			if err := os.Remove(socket); err != nil {
				t.Fatal(err)
			}
		} else {
			cancel()
		}
		select {
		case err := <-done:
			if (err != nil) != (attempt == 0) {
				t.Fatalf("unexpected stop result on attempt %d: %v", attempt, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("plugin did not stop after socket removal or shutdown")
		}
	}
}
