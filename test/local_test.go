/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/image-spec/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestLocalOCI(t *testing.T) {
	phase := os.Getenv("CONFIDENTIAL_LOCAL_PHASE")
	if phase == "" {
		t.Skip("run local-smoke.sh for the Linux integration")
	}
	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), "k8s.io"), time.Minute)
	defer cancel()
	socket := os.Getenv("CONFIDENTIAL_LOCAL_SOCKET")
	ref := os.Getenv("CONFIDENTIAL_LOCAL_IMAGE")
	conn, err := grpc.DialContext(ctx, socket, grpc.WithBlock(), grpc.WithInsecure(),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", address)
		}))
	must(t, err)
	defer conn.Close()
	client, err := containerd.NewWithConn(conn)
	must(t, err)
	imageSocket := os.Getenv("CONFIDENTIAL_LOCAL_IMAGE_SOCKET")
	imageConn := conn
	if imageSocket != "" {
		imageConn, err = grpc.NewClient("unix://"+imageSocket, grpc.WithInsecure())
		must(t, err)
		defer imageConn.Close()
	}
	images := cri.NewImageServiceClient(imageConn)
	handler, configured := os.LookupEnv("CONFIDENTIAL_LOCAL_RUNTIME_HANDLER")
	if !configured {
		handler = "confidential"
	}
	imageSpec := &cri.ImageSpec{Image: ref, RuntimeHandler: handler}
	request := &cri.PullImageRequest{Image: imageSpec, SandboxConfig: &cri.PodSandboxConfig{}}
	switch phase {
	case "absent", "ready":
		result, err := images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: imageSpec})
		must(t, err)
		if (result.GetImage() != nil) != (phase == "ready") {
			t.Fatalf("unexpected readiness for %q: %v", ref, result)
		}
	case "pull-fails":
		_, err := images.PullImage(ctx, request)
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expected a descriptor readiness error, got %v", err)
		}
	case "unstaged":
		local, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		_, err := images.PullImage(local, request)
		if err == nil || !strings.Contains(err.Error(), "stage layer") {
			t.Fatalf("expected an unstaged layer to fail without invoking the worker: %v", err)
		}
	case "pull":
		result, err := images.PullImage(ctx, request)
		must(t, err)
		if result.ImageRef == "" {
			t.Fatal("CRI PullImage returned an empty image reference")
		}
		status, err := images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: imageSpec})
		must(t, err)
		if status.Image == nil || status.Image.Id != result.ImageRef {
			t.Fatalf("CRI ImageStatus did not report the pulled image %q: %v", result.ImageRef, status)
		}
		image, err := client.GetImage(ctx, ref)
		must(t, err)
		if got, want := image.Target().Digest.String(), os.Getenv("CONFIDENTIAL_EXPECTED_MANIFEST"); got != want {
			t.Fatalf("CRI stored manifest %q, want %q", got, want)
		}
	case "native-snapshot":
		image, err := client.GetImage(ctx, ref)
		must(t, err)
		unpacked, err := image.IsUnpacked(ctx, "native")
		must(t, err)
		if !unpacked {
			t.Fatal("native image snapshot is missing")
		}
	case "legacy-confidential":
		imageSpec.RuntimeHandler = ""
		imageSpec.Annotations = map[string]string{"io.containerd.cri.runtime-handler": "confidential"}
		request.SandboxConfig.Annotations = imageSpec.Annotations
		if _, err := images.PullImage(ctx, request); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("legacy confidential pull must fail without falling back to a native pull: %v", err)
		}
		if _, err := images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: imageSpec}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("legacy confidential status must fail without using native readiness: %v", err)
		}
	case "offline":
		runtime := cri.NewRuntimeServiceClient(conn)
		podConfig := &cri.PodSandboxConfig{
			Metadata: &cri.PodSandboxMetadata{Name: "offline", Namespace: "test", Uid: "offline"},
			Linux: &cri.LinuxPodSandboxConfig{SecurityContext: &cri.LinuxSandboxSecurityContext{
				NamespaceOptions: &cri.NamespaceOption{Network: cri.NamespaceMode_NODE},
			}},
		}
		local, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		pod, err := runtime.RunPodSandbox(local, &cri.RunPodSandboxRequest{Config: podConfig, RuntimeHandler: "confidential"})
		must(t, err)
		ready, err := images.ImageStatus(local, &cri.ImageStatusRequest{Image: imageSpec})
		must(t, err)
		imageID := ready.GetImage().GetId()
		if imageID == "" {
			t.Fatal("offline ImageStatus returned no image ID")
		}
		create := &cri.CreateContainerRequest{
			PodSandboxId: pod.GetPodSandboxId(), SandboxConfig: podConfig,
			Config: &cri.ContainerConfig{
				Metadata: &cri.ContainerMetadata{Name: "offline"},
				Image:    &cri.ImageSpec{Image: imageID, UserSpecifiedImage: ref}, Command: []string{"/unused"},
				Linux: &cri.LinuxContainerConfig{SecurityContext: &cri.LinuxContainerSecurityContext{
					RunAsUser: &cri.Int64Value{Value: 1000}, RunAsGroup: &cri.Int64Value{Value: 1000},
					SupplementalGroupsPolicy: cri.SupplementalGroupsPolicy_Strict,
				}},
			},
		}
		result, err := runtime.CreateContainer(local, create)
		must(t, err)
		if result.GetContainerId() == "" {
			t.Fatal("CRI CreateContainer returned an empty ID")
		}
		// The shell mounts these snapshots after this process exits. Retain
		// the lease until the isolated test daemon shuts down.
		ctx, _, err := client.WithLease(ctx, leases.WithExpiration(10*time.Minute))
		must(t, err)
		image, err := client.GetImage(ctx, ref)
		must(t, err)
		diffIDs, err := image.RootFS(ctx)
		must(t, err)
		parent := identity.ChainID(diffIDs)
		sn := client.SnapshotService("conceal")
		first, err := sn.Prepare(ctx, "offline-a", parent.String())
		must(t, err)
		second, err := sn.Prepare(ctx, "offline-b", parent.String())
		must(t, err)
		if len(first) != 3 || len(second) != 3 || !reflect.DeepEqual(first[:2], second[:2]) ||
			first[2].Source == second[2].Source {
			t.Fatalf("expected shared lowers and private uppers: %v %v", first, second)
		}
		f, err := os.Create(os.Getenv("CONFIDENTIAL_LOCAL_MOUNTS"))
		must(t, err)
		must(t, json.NewEncoder(f).Encode([][]mount.Mount{first, second}))
		must(t, f.Close())
		must(t, os.Rename(first[0].Source, first[0].Source+".unavailable"))
		defer os.Rename(first[0].Source+".unavailable", first[0].Source)
		if imageSocket != "" {
			result, err := images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: imageSpec})
			must(t, err)
			if result.GetImage() != nil {
				t.Fatalf("wrapper reported an image with a missing lower: %v", result)
			}
		}
		create.Config.Metadata.Name = "missing-backing"
		missing, stopMissing := context.WithTimeout(ctx, 3*time.Second)
		defer stopMissing()
		if _, err := runtime.CreateContainer(missing, create); err == nil || !strings.Contains(err.Error(), "is missing") {
			t.Fatalf("CRI CreateContainer did not fail promptly for missing backing: %v", err)
		}
		if _, err := sn.Stat(ctx, parent.String()); !errdefs.IsFailedPrecondition(err) {
			t.Fatalf("image with a missing backing file was reported ready: %v", err)
		}
		if _, err := sn.Prepare(ctx, "offline-missing", parent.String()); !errdefs.IsFailedPrecondition(err) {
			t.Fatalf("create with missing lower: %v", err)
		}
	default:
		t.Fatal(fmt.Errorf("unknown local integration phase %q", phase))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
