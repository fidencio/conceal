// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	deviceapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

const deviceID = "concealer"

type plugin struct {
	deviceapi.UnimplementedDevicePluginServer
	paths []string
}

func (p *plugin) healthy() bool {
	for _, path := range p.paths {
		info, err := os.Stat(path)
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return false
		}
	}
	return true
}

func (*plugin) GetDevicePluginOptions(context.Context, *deviceapi.Empty) (*deviceapi.DevicePluginOptions, error) {
	return &deviceapi.DevicePluginOptions{}, nil
}

func (p *plugin) ListAndWatch(_ *deviceapi.Empty, stream deviceapi.DevicePlugin_ListAndWatchServer) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var last string
	for {
		health := deviceapi.Unhealthy
		if p.healthy() {
			health = deviceapi.Healthy
		}
		if health != last {
			if err := stream.Send(&deviceapi.ListAndWatchResponse{
				Devices: []*deviceapi.Device{{ID: deviceID, Health: health}},
			}); err != nil {
				return err
			}
			last = health
		}
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-ticker.C:
		}
	}
}

func (p *plugin) Allocate(_ context.Context, request *deviceapi.AllocateRequest) (*deviceapi.AllocateResponse, error) {
	if len(request.ContainerRequests) != 1 {
		return nil, status.Error(codes.InvalidArgument, "expected one container request")
	}
	ids := request.ContainerRequests[0].GetDevicesIds()
	if len(ids) != 1 || ids[0] != deviceID {
		return nil, status.Error(codes.InvalidArgument, "invalid Concealer device ID")
	}
	if !p.healthy() {
		return nil, status.Error(codes.Unavailable, "Concealer host devices unavailable")
	}
	container := &deviceapi.ContainerAllocateResponse{}
	for _, path := range p.paths {
		container.Devices = append(container.Devices, &deviceapi.DeviceSpec{
			HostPath: path, ContainerPath: path, Permissions: "rw",
		})
	}
	return &deviceapi.AllocateResponse{ContainerResponses: []*deviceapi.ContainerAllocateResponse{container}}, nil
}

func serve(ctx context.Context, directory, resource string, p *plugin) error {
	const endpoint = "concealer.sock"
	socket := filepath.Join(directory, endpoint)
	// A kubelet restart or a previous unclean exit can leave a stale endpoint.
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := grpc.NewServer()
	defer server.Stop()
	deviceapi.RegisterDevicePluginServer(server, p)
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(listener) }()

	conn, err := grpc.NewClient("unix://"+filepath.Join(directory, "kubelet.sock"),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	registerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = deviceapi.NewRegistrationClient(conn).Register(registerCtx, &deviceapi.RegisterRequest{
		Version: deviceapi.Version, Endpoint: endpoint, ResourceName: resource,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("register with kubelet: %w", err)
	}
	log.Printf("registered %s with kubelet", resource)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-serveResult:
			return err
		case <-ticker.C:
			// Kubelet removes plugin sockets when it starts.
			if _, err := os.Stat(socket); err != nil {
				return fmt.Errorf("device plugin socket lost: %w", err)
			}
		}
	}
}

func main() {
	snp := flag.Bool("snp", false, "include /dev/sev in the allocation")
	resource := flag.String("resource", "conceal.io/kvm", "kubelet extended resource name")
	flag.Parse()

	p := &plugin{paths: []string{"/dev/kvm"}}
	if *snp {
		p.paths = append(p.paths, "/dev/sev")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	for ctx.Err() == nil {
		if err := serve(ctx, deviceapi.DevicePluginPath, *resource, p); err != nil && ctx.Err() == nil {
			log.Print(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
