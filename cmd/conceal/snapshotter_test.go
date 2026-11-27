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
	"io/ioutil"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/v2/contrib/snapshotservice"
	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/proxy"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/grpc"
)

func TestPreparedLayersThroughContainerdMetadata(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	backend, err := newSnapshotter(filepath.Join(root, "backend"), 4096)
	must(t, err)
	defer func() {
		if backend != nil {
			backend.Close()
		}
	}()
	db, err := bolt.Open(filepath.Join(root, "containerd.db"), 0600, nil)
	must(t, err)
	defer db.Close()
	var mdb *metadata.DB
	open := func() snapshots.Snapshotter {
		var remote snapshots.Snapshotter = backend
		if os.Getenv("CONCEAL_TEST_UNIX_SOCKET") == "1" {
			remote = unixProxy(t, backend)
		}
		m := metadata.NewDB(db, nil, map[string]snapshots.Snapshotter{"conceal": remote})
		must(t, m.Init(ctx))
		mdb = m
		return m.Snapshotter("conceal")
	}
	sn := open()

	pull := func(ref digest.Digest, parent string) error {
		_, err := sn.Prepare(ctx, "extract-"+ref.String(), parent,
			snapshots.WithLabels(map[string]string{refLabel: ref.String()}))
		return err
	}
	stage := func(ref digest.Digest, content []byte) string {
		d := digest.FromBytes(content)
		path := filepath.Join(backend.root, "blobs", d.Encoded())
		must(t, ioutil.WriteFile(path, content, 0400))
		must(t, ioutil.WriteFile(filepath.Join(backend.root, "refs", ref.Encoded()), []byte(d), 0400))
		return path
	}

	base := digest.FromString("base chain")
	top := digest.FromString("top chain")
	if err := pull(base, ""); !errdefs.IsFailedPrecondition(err) {
		t.Fatalf("pull without prepared blob = %v", err)
	}
	basePath := stage(base, []byte("opaque base fixture"))
	topPath := stage(top, []byte("opaque top fixture"))
	for _, layer := range []struct {
		ref    digest.Digest
		parent string
	}{{base, ""}, {top, base.String()}} {
		if err := pull(layer.ref, layer.parent); !errdefs.IsAlreadyExists(err) {
			t.Fatalf("import %s = %v, want remote snapshot success", layer.ref, err)
		}
		if _, err := sn.Stat(ctx, layer.ref.String()); err != nil {
			t.Fatalf("containerd did not register %s: %v", layer.ref, err)
		}
		must(t, os.Remove(filepath.Join(backend.root, "refs", layer.ref.Encoded())))
	}

	first, err := sn.Prepare(ctx, "container-a", top.String())
	must(t, err)
	must(t, backend.Close())
	backend = nil
	backend, err = newSnapshotter(filepath.Join(root, "backend"), 4096)
	must(t, err)
	sn = open()
	recovered, err := sn.Mounts(ctx, "container-a")
	must(t, err)
	second, err := sn.Prepare(ctx, "container-b", top.String())
	must(t, err)
	if !reflect.DeepEqual(first, recovered) || len(first) != 3 || len(second) != 3 {
		t.Fatalf("unexpected mount descriptions: %v %v %v", first, recovered, second)
	}
	if first[0].Source != topPath || first[1].Source != basePath ||
		!reflect.DeepEqual(first[:2], second[:2]) || first[2].Source == second[2].Source {
		t.Fatalf("expected shared lowers and distinct uppers: %v %v", first, second)
	}

	must(t, os.Rename(topPath, topPath+".missing"))
	if _, err := sn.Prepare(ctx, "container-c", top.String()); !errdefs.IsFailedPrecondition(err) {
		t.Fatalf("create without backing = %v", err)
	}
	if _, err := sn.Stat(ctx, "container-c"); !errdefs.IsNotFound(err) {
		t.Fatalf("failed create leaked a snapshot: %v", err)
	}
	must(t, os.Rename(topPath+".missing", topPath))
	must(t, sn.Remove(ctx, "container-a"))
	_, err = mdb.GarbageCollect(ctx)
	must(t, err)
	if _, err := os.Stat(first[2].Source); !os.IsNotExist(err) {
		t.Fatalf("removed upper still exists: %v", err)
	}
	if _, err := os.Stat(first[0].Source); err != nil {
		t.Fatalf("removing one container affected the shared lower: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func unixProxy(t *testing.T, backend *snapshotter) snapshots.Snapshotter {
	t.Helper()
	dir, err := ioutil.TempDir("/tmp", "csnap-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "proxy.sock")
	listener, err := net.Listen("unix", socket)
	must(t, err)
	server := grpc.NewServer()
	snapshotsapi.RegisterSnapshotsServer(server, snapshotservice.FromSnapshotter(backend))
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, socket, grpc.WithInsecure(), grpc.WithBlock(),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", address)
		}))
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	return proxy.NewSnapshotter(snapshotsapi.NewSnapshotsClient(conn), "conceal")
}
