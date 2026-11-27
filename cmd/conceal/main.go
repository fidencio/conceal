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
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/v2/contrib/snapshotservice"
	"github.com/opencontainers/go-digest"
	"google.golang.org/grpc"
)

func main() {
	preparedSocket := flag.String("prepared-socket", "", "experimental prepared-image Unix API for CRI-O")
	socket := flag.String("socket", "", "Unix socket in a private directory")
	root := flag.String("root", "", "snapshot metadata and prepared blob directory")
	upperSize := flag.Int64("upper-size", 1<<30, "upper placeholder size in bytes; guest-memory uppers do not attach it")
	worker := flag.String("prepare-url", "", "HTTPS worker endpoint for OCI layer preparation")
	prepareCA := flag.String("prepare-ca", "", "trusted preparation worker CA (PEM)")
	prepareCert := flag.String("prepare-client-cert", "", "client certificate for the preparation API (PEM)")
	prepareKey := flag.String("prepare-client-key", "", "client key for the preparation API (PEM)")
	imageSocket := flag.String("cri-image-socket", "", "serve the CRI image wrapper on this Unix socket")
	criSocket := flag.String("containerd-socket", "", "upstream containerd Unix socket for the CRI image wrapper")
	snapshotterName := flag.String("snapshotter", "conceal", "snapshotter for confidential images")
	defaultSnapshotter := flag.String("native-snapshotter", "overlayfs", "default containerd CRI image snapshotter for runtimes without an override")
	listen := flag.String("worker-listen", "", "run OCI preparation worker on this HTTPS address")
	workerTrustee := flag.String("worker-trustee", "", "measured worker Trustee authority configuration path (JSON)")
	workerVault := flag.String("worker-vault", "", "measured worker Vault configuration path (JSON)")
	workerAuthorization := flag.String("worker-authorization", "", "owner authorization policy path (JSON)")
	workerRegistryNetwork := flag.String("worker-registry-network", "", "measured registry network policy path (JSON)")
	workerResolutionConcurrency := flag.Int("worker-max-concurrent-resolutions", 8, "maximum concurrent manifest resolutions")
	workerMaxLayer := flag.Int64("worker-max-layer-bytes", defaultLayerLimit, "maximum bytes per source and expanded layer")
	workerConcurrency := flag.Int("worker-max-concurrent-preparations", 1, "maximum concurrent layer preparations per worker")
	cert := flag.String("worker-cert", "", "worker PEM certificate")
	key := flag.String("worker-key", "", "fixture worker PEM private key path")
	registry := flag.String("worker-registry", "", "registry accepted by the worker")
	seal := flag.String("worker-seal", "", "worker sealing command")
	skopeo := flag.String("worker-skopeo", "skopeo", "Skopeo executable on the preparation worker")
	signer := flag.String("worker-signing-key", "", "fixture worker Ed25519 signing key path (PKCS#8 PEM)")
	keyRepository := flag.String("worker-key-repository", "", "Trustee repository for confidential layer keys")
	registryAuth := flag.String("worker-registry-auth-resource", "", "Trustee resource containing registry auth.json")
	cdhConfig := flag.String("worker-cdh-config", "", "guest-local CDH configuration for requesting layer keys")
	cdhCommand := flag.String("worker-cdh-command", "cdh-oneshot", "guest-local CDH-compatible executable")
	verify := flag.Bool("verify-mounts", false, "verify mount descriptions from stdin and emit dm-verity parameters")
	manifest := flag.String("expected-manifest", "", "trusted OCI manifest digest for mount verification")
	public := flag.String("worker-public-key", "", "trusted worker Ed25519 public key (PEM)")
	flag.Parse()
	if *preparedSocket != "" {
		if err := servePrepared(*preparedSocket, *root, *worker, *public, *upperSize, *prepareCA, *prepareCert, *prepareKey); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *imageSocket != "" {
		if err := serveImages(*imageSocket, *criSocket, *snapshotterName, *defaultSnapshotter, *root, *worker, *public, *prepareCA, *prepareCert, *prepareKey); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *verify {
		key, err := verifierKey(*public)
		if err == nil {
			err = emitVerifiedMounts(os.Stdout, os.Stdin, key, digest.Digest(*manifest), *root)
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listen != "" {
		if err := runWorker(*listen, *cert, *key, *registry, *root, *seal, *skopeo, *signer, *keyRepository, *cdhConfig, *cdhCommand, *registryAuth, *workerAuthorization, *workerVault, *workerTrustee, *workerRegistryNetwork, *workerConcurrency, *workerResolutionConcurrency, *workerMaxLayer); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *socket == "" || *root == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := serve(*socket, *root, *upperSize); err != nil {
		log.Fatal(err)
	}
}

func serve(socket, root string, upperSize int64) error {
	sn, err := newSnapshotter(root, upperSize)
	if err != nil {
		return err
	}
	defer sn.Close()
	return serveUnix(socket, func(server *grpc.Server) {
		snapshotsapi.RegisterSnapshotsServer(server, snapshotservice.FromSnapshotter(sn))
	})
}

func serveUnix(socket string, register func(*grpc.Server)) error {
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return fmt.Errorf("restrict Unix socket: %w", err)
	}
	server := grpc.NewServer()
	register(server)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			server.GracefulStop()
		case <-done:
		}
	}()
	return server.Serve(l)
}
