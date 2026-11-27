// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	docker "github.com/distribution/reference"
	"github.com/moby/locker"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// The node has one kubelet image endpoint. Its routing registry is maintained
// atomically by kata-deploy; each snapshotter installation owns one entry.
type imageRoutes struct {
	Version int               `json:"version"`
	Routes  map[string]string `json:"routes"`
}

func loadImageRoutes(path string) (imageRoutes, error) {
	var result imageRoutes
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return result, fmt.Errorf("CRI image routing registry too large or unreadable")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Version != 1 || len(result.Routes) > 128 {
		return imageRoutes{}, fmt.Errorf("invalid CRI image routing registry")
	}
	for name, socket := range result.Routes {
		if !concealSnapshotter(name) || strings.ContainsAny(name, "/\\\x00") ||
			socket != filepath.Join("/run/kata-conceal", name, "images", "images.sock") {
			return imageRoutes{}, fmt.Errorf("invalid Conceal snapshotter route")
		}
	}
	return result, nil
}

func concealSnapshotter(name string) bool {
	return name == "conceal" || strings.HasPrefix(name, "conceal-")
}

type imageRouter struct {
	cri.UnimplementedImageServiceServer
	native             cri.ImageServiceClient
	runtime            cri.RuntimeServiceClient
	configPath         string
	defaultSnapshotter string
	mu                 sync.Mutex
	clients            map[string]cri.ImageServiceClient
	connections        []*grpc.ClientConn
	closed             bool
	pulls              locker.Locker
}

func serveImageRouter(socket, upstream, configPath, defaultSnapshotter string) error {
	if !filepath.IsAbs(socket) || !filepath.IsAbs(upstream) || socket == upstream || !filepath.IsAbs(configPath) || defaultSnapshotter == "" || concealSnapshotter(defaultSnapshotter) {
		return fmt.Errorf("CRI image router requires separate absolute sockets, registry path and native snapshotter")
	}
	if _, err := loadImageRoutes(configPath); err != nil {
		return err
	}
	conn, err := grpc.NewClient("unix://"+upstream, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	router := &imageRouter{native: cri.NewImageServiceClient(conn), runtime: cri.NewRuntimeServiceClient(conn),
		configPath: configPath, defaultSnapshotter: defaultSnapshotter, clients: map[string]cri.ImageServiceClient{}}
	defer func() {
		router.mu.Lock()
		defer router.mu.Unlock()
		router.closed = true
		for _, conn := range router.connections {
			_ = conn.Close()
		}
	}()
	return serveUnix(socket, func(server *grpc.Server) { cri.RegisterImageServiceServer(server, router) })
}

func (r *imageRouter) backend(ctx context.Context, image *cri.ImageSpec, sandbox *cri.PodSandboxConfig) (cri.ImageServiceClient, error) {
	routes, err := loadImageRoutes(r.configPath)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CRI image routing registry is unavailable")
	}
	response, err := r.runtime.Status(ctx, &cri.StatusRequest{Verbose: true})
	if err != nil {
		return nil, err
	}
	var config struct {
		Containerd struct {
			DefaultRuntimeName string `json:"defaultRuntimeName"`
			Runtimes           map[string]struct {
				Snapshotter string `json:"snapshotter"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	if json.Unmarshal([]byte(response.GetInfo()["config"]), &config) != nil || config.Containerd.DefaultRuntimeName == "" {
		return nil, status.Error(codes.Internal, "invalid containerd runtime configuration")
	}
	handler := image.GetRuntimeHandler()
	if handler == "" {
		for _, legacy := range []string{image.GetAnnotations()[legacyRuntimeHandler], sandbox.GetAnnotations()[legacyRuntimeHandler]} {
			if concealSnapshotter(config.Containerd.Runtimes[legacy].Snapshotter) {
				return nil, status.Error(codes.FailedPrecondition, "confidential image requests require ImageSpec.runtime_handler")
			}
		}
		handler = config.Containerd.DefaultRuntimeName
		if concealSnapshotter(config.Containerd.Runtimes[handler].Snapshotter) {
			return nil, status.Error(codes.FailedPrecondition, "Conceal cannot be the default runtime image path")
		}
	}
	runtime, ok := config.Containerd.Runtimes[handler]
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "unknown runtime handler")
	}
	snapshotter := runtime.Snapshotter
	if snapshotter == "" {
		snapshotter = r.defaultSnapshotter
	}
	socket, found := routes.Routes[snapshotter]
	if !found {
		if concealSnapshotter(snapshotter) {
			return nil, status.Error(codes.FailedPrecondition, "Conceal snapshotter has no registered image backend")
		}
		return r.native, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, status.Error(codes.Unavailable, "CRI image router is stopping")
	}
	if client, ok := r.clients[socket]; ok {
		return client, nil
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	client := cri.NewImageServiceClient(conn)
	r.clients[socket], r.connections = client, append(r.connections, conn)
	return client, nil
}

func (r *imageRouter) PullImage(ctx context.Context, req *cri.PullImageRequest) (*cri.PullImageResponse, error) {
	backend, err := r.backend(ctx, req.GetImage(), req.GetSandboxConfig())
	if err != nil {
		return nil, err
	}
	ref, err := docker.ParseDockerRef(req.GetImage().GetImage())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid image reference")
	}
	// All backends publish into containerd's shared image store. Serialize the
	// same image across installations; unrelated image pulls remain independent.
	r.pulls.Lock(ref.String())
	defer r.pulls.Unlock(ref.String())
	return backend.PullImage(ctx, req)
}

func (r *imageRouter) ImageStatus(ctx context.Context, req *cri.ImageStatusRequest) (*cri.ImageStatusResponse, error) {
	backend, err := r.backend(ctx, req.GetImage(), nil)
	if err != nil {
		return nil, err
	}
	return backend.ImageStatus(ctx, req)
}
func (r *imageRouter) ListImages(ctx context.Context, req *cri.ListImagesRequest) (*cri.ListImagesResponse, error) {
	return r.native.ListImages(ctx, req)
}
func (r *imageRouter) RemoveImage(ctx context.Context, req *cri.RemoveImageRequest) (*cri.RemoveImageResponse, error) {
	return r.native.RemoveImage(ctx, req)
}
func (r *imageRouter) ImageFsInfo(ctx context.Context, req *cri.ImageFsInfoRequest) (*cri.ImageFsInfoResponse, error) {
	return r.native.ImageFsInfo(ctx, req)
}
func (r *imageRouter) StreamImages(req *cri.StreamImagesRequest, out grpc.ServerStreamingServer[cri.StreamImagesResponse]) error {
	in, err := r.native.StreamImages(out.Context(), req)
	if err != nil {
		return err
	}
	for {
		item, err := in.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := out.Send(item); err != nil {
			return err
		}
	}
}
