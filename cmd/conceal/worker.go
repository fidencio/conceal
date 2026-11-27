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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fidencio/conceal/internal/registryaccess"
	"github.com/fidencio/conceal/internal/workeraccess"

	docker "github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
)

type worker struct {
	registry          string
	root              string
	seal              string
	skopeo            string
	signing           ed25519.PrivateKey
	keyRepository     string
	cdhConfig         string
	cdhCommand        string
	registryAuth      string
	recovery          recoveryKeys
	access            *workeraccess.Policy
	authority         workerAuthority
	registryNetwork   *registryaccess.Network
	registryTransport http.RoundTripper
	maxLayerBytes     int64

	preparationSlots chan struct{}
	preparationQueue chan struct{}
	resolveSlots     chan struct{}
}

func runWorker(address, cert, key, registry, root, seal, skopeo, signer, keyRepository, cdhConfig, cdhCommand, registryAuth, authorizationPath, vaultPath, trusteePath, registryNetworkPath string, concurrency, maxResolutions int, maxLayerBytes int64) error {
	if concurrency < 1 || concurrency > 128 || maxResolutions < 1 || maxResolutions > 128 || maxLayerBytes < 1 {
		return fmt.Errorf("worker requires positive layer size, and between 1 and 128 slots per operation")
	}
	if registry == "" || root == "" || seal == "" {
		return fmt.Errorf("worker requires registry, state root and sealing command")
	}
	if keyRepository != "" {
		if authorizationPath == "" || (vaultPath == "") == (trusteePath == "") || cert != "" || key != "" || signer != "" {
			return fmt.Errorf("Trustee worker requires owner authorization and exactly one worker authority without local TLS or signing keys")
		}
	} else if cert == "" || !filepath.IsAbs(key) || !filepath.IsAbs(signer) || vaultPath != "" || trusteePath != "" {
		return fmt.Errorf("fixture worker requires local TLS and signing material")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	var access *workeraccess.Policy
	if authorizationPath != "" {
		data, err := os.ReadFile(authorizationPath)
		if err != nil {
			return fmt.Errorf("read worker authorization policy: %w", err)
		}
		access = new(workeraccess.Policy)
		if err := json.Unmarshal(data, access); err != nil {
			return fmt.Errorf("invalid worker authorization policy JSON")
		}
		tlsConfig.ClientCAs, err = access.ClientCAs()
		if err != nil {
			return err
		}
		// Readiness uses server TLS without a client key. Every data request
		// separately requires a verified peer and a matching owner grant.
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	}
	if registryAuth != "" && (keyRepository == "" || !strings.HasPrefix(registryAuth, trusteeKeyPrefix)) {
		return fmt.Errorf("registry authentication requires a Trustee resource URI and Trustee layer keys")
	}
	if keyRepository != "" || cdhConfig != "" {
		if !validKeyRepository(keyRepository) || !filepath.IsAbs(cdhConfig) {
			return fmt.Errorf("Trustee layer keys require a valid repository and an absolute CDH config path")
		}
		var err error
		cdhCommand, err = exec.LookPath(cdhCommand)
		if err != nil {
			return fmt.Errorf("locate CDH: %w", err)
		}
		root = filepath.Join(root, "trustee-"+keyRepository)
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	var network *registryaccess.Network
	var err error
	if keyRepository != "" {
		var policy registryaccess.Policy
		if registryNetworkPath != "" {
			raw, err := os.ReadFile(registryNetworkPath)
			if err != nil {
				return fmt.Errorf("read registry network policy: %w", err)
			}
			if err := json.Unmarshal(raw, &policy); err != nil {
				return fmt.Errorf("invalid registry network policy")
			}
		}
		network, err = registryaccess.New(registryHost(registry), policy)
		if err != nil {
			return err
		}
	} else {
		skopeo, err = exec.LookPath(skopeo)
		if err != nil {
			return fmt.Errorf("locate fixture Skopeo: %w", err)
		}
	}
	var registryTransport *http.Transport
	if network != nil {
		registryTransport = http.DefaultTransport.(*http.Transport).Clone()
		registryTransport.ResponseHeaderTimeout = transferIdleTimeout
		defer registryTransport.CloseIdleConnections()
	}
	w := &worker{
		registry: registry, root: root, seal: seal, skopeo: skopeo,
		keyRepository: keyRepository, cdhConfig: cdhConfig, cdhCommand: cdhCommand, registryAuth: registryAuth,
		preparationSlots: make(chan struct{}, concurrency), access: access,
		preparationQueue: make(chan struct{}, concurrency*2), resolveSlots: make(chan struct{}, maxResolutions),
		registryNetwork: network, maxLayerBytes: maxLayerBytes,
	}
	if registryTransport != nil {
		w.registryTransport = registryTransport
	}
	server := &http.Server{
		Addr: address, Handler: w, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
	}
	if keyRepository == "" {
		signerPEM, err := os.ReadFile(signer)
		if err != nil {
			return fmt.Errorf("load fixture signing key: %w", err)
		}
		w.signing, err = workerSigningKey(signerPEM)
		clear(signerPEM)
		if err != nil {
			return err
		}
		w.recovery, err = newRecoveryKeys(w.signing, keyRepository)
		if err != nil {
			return err
		}
		return server.ListenAndServeTLS(cert, key)
	}
	var recoveryURI string
	if vaultPath != "" {
		authority, err := newWorkerVault(vaultPath, w.trusteeResource)
		if err != nil {
			return err
		}
		if registryAuth == authority.config.TokenURI {
			return fmt.Errorf("registry credentials require a distinct Trustee resource")
		}
		w.authority, recoveryURI = authority, authority.config.RecoveryKeyURI
	} else {
		authority, err := newWorkerTrustee(trusteePath, keyRepository)
		if err != nil {
			return err
		}
		w.authority, recoveryURI = authority, authority.config.RecoveryKeyURI
	}
	if registryAuth == recoveryURI {
		return fmt.Errorf("registry credentials require a distinct Trustee resource")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := w.authority.authorize(ctx); err != nil {
		return err
	}
	recoveryRoot, err := w.trusteeResource(ctx, recoveryURI)
	if err != nil {
		return fmt.Errorf("load worker recovery key: %w", err)
	}
	w.recovery, err = recoveryFromRoot(recoveryRoot, keyRepository)
	clear(recoveryRoot)
	if err != nil {
		return err
	}
	if _, err := w.authority.certificate(ctx); err != nil {
		return err
	}
	cancel()
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return w.authority.certificate(hello.Context())
	}
	return server.ListenAndServeTLS("", "")
}

func (w *worker) keyRef(diff digest.Digest) string {
	if w.keyRepository == "" {
		return fixtureKeyPrefix + diff.String()
	}
	return trusteeKeyPrefix + w.keyRepository + "/confidential-layer/" + diff.Encoded()
}

func (w *worker) sealLayer(ctx context.Context, input, output string, diff digest.Digest) error {
	if w.keyRepository == "" {
		_, err := commandOutput(ctx, w.seal, input, output, diff.String())
		return err
	}

	key, err := w.trusteeResource(ctx, w.keyRef(diff))
	if err != nil {
		return err
	}
	defer clear(key)
	if len(key) != 32 {
		return fmt.Errorf("CDH returned an invalid layer key")
	}
	seal := exec.CommandContext(ctx, w.seal, input, output, diff.String())
	seal.Stdin = bytes.NewReader(key)
	if err := seal.Run(); err != nil {
		return fmt.Errorf("seal layer with a Trustee key: %w", err)
	}
	return nil
}

func (w *worker) trusteeResource(ctx context.Context, uri string) ([]byte, error) {
	return w.cdhOutput(ctx, "get-resource", "--resource-uri", uri)
}

func (w *worker) cdhOutput(ctx context.Context, args ...string) ([]byte, error) {
	bin := w.cdhCommand
	if bin == "" {
		bin = "cdh-oneshot"
	}
	cdh := exec.CommandContext(ctx, bin, append([]string{"--config", w.cdhConfig, "--retry", "0"}, args...)...)
	cdh.Env = append(os.Environ(), "RUST_LOG=off")
	encoded, err := cdh.Output()
	defer clear(encoded)
	if err != nil {
		return nil, fmt.Errorf("CDH did not release the requested resource: %w", err)
	}
	encoded = bytes.TrimSpace(encoded)
	key := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(key, encoded)
	if err != nil || n == 0 {
		clear(key)
		return nil, fmt.Errorf("CDH returned an invalid resource")
	}
	return key[:n], nil
}

func (w *worker) authorizeOwner(ctx context.Context) error {
	if w.authority == nil {
		return nil
	}
	return w.authority.authorize(ctx)
}

func (w *worker) signDescriptor(ctx context.Context, descriptor layerDescriptor) ([]byte, error) {
	if w.authority == nil {
		return signLayer(w.signing, descriptor)
	}
	return w.authority.sign(ctx, descriptor)
}

func (w *worker) registryAuthFile(ctx context.Context) (string, func(), error) {
	if err := w.authorizeOwner(ctx); err != nil {
		return "", nil, err
	}
	if w.registryAuth == "" {
		return "", func() {}, nil
	}
	data, err := w.trusteeResource(ctx, w.registryAuth)
	if err != nil {
		return "", nil, err
	}
	defer clear(data)
	var config struct {
		Auths map[string]json.RawMessage `json:"auths"`
	}
	if err := json.Unmarshal(data, &config); err != nil || len(config.Auths) == 0 {
		return "", nil, fmt.Errorf("Trustee registry resource must contain an auths map")
	}
	return memoryAuthFile(data)
}

var errWorkerAccessDenied = errors.New("worker access denied")

func (w *worker) authorizes(req *http.Request, repository string, digest digest.Digest) bool {
	if w.access == nil {
		return true
	}
	var client *x509.Certificate
	if req.TLS != nil && len(req.TLS.VerifiedChains) != 0 && len(req.TLS.VerifiedChains[0]) != 0 {
		client = req.TLS.VerifiedChains[0][0]
	}
	return w.access.Allows(client, repository, digest.String())
}

func (w *worker) ServeHTTP(resp http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet && req.URL.Path == "/readyz" {
		if w.authority == nil {
			http.Error(resp, "attested authority required", http.StatusServiceUnavailable)
			return
		}
		if err := w.authority.authorize(req.Context()); err != nil {
			http.Error(resp, "worker authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		resp.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/healthz" {
		resp.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(resp, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if strings.HasSuffix(req.URL.Path, "/resolve") {
		w.serveResolve(resp, req)
		return
	}
	var layer layerRequest
	if err := json.NewDecoder(http.MaxBytesReader(resp, req.Body, maxResolutionResponse)).Decode(&layer); err != nil {
		writePullError(resp, invalidPull)
		return
	}
	if w.access != nil {
		ref, err := docker.ParseDockerRef(layer.Image)
		if err != nil || !w.authorizes(req, ref.Name(), layer.Manifest) {
			writePullError(resp, deniedPull)
			return
		}
		subject, err := sourceSignatureSubject(layer.Manifest, layer.SourceIndexes)
		if err != nil || !w.authorizes(req, ref.Name(), subject) {
			writePullError(resp, deniedPull)
			return
		}
		if pinned, ok := ref.(docker.Canonical); ok && pinned.Digest() != subject {
			writePullError(resp, deniedPull)
			return
		}
	}
	ctx := req.Context()
	if w.preparationQueue != nil {
		select {
		case w.preparationQueue <- struct{}{}:
			defer func() { <-w.preparationQueue }()
		default:
			writePullError(resp, workerBusy)
			return
		}
	}
	queueTimer := time.NewTimer(preparationQueueTimeout)
	defer queueTimer.Stop()
	select {
	case w.preparationSlots <- struct{}{}:
	case <-queueTimer.C:
		writePullError(resp, workerBusy)
		return
	case <-ctx.Done():
		return
	}
	// Keep the slot until the response and its scratch files are gone.
	defer func() { <-w.preparationSlots }()
	if ctx.Err() != nil {
		return
	}
	descriptor, path, mediaType, err := w.prepare(ctx, layer)
	if errors.Is(err, errWorkerRevoked) {
		writePullError(resp, deniedPull)
		return
	}
	if err != nil {
		writePullError(resp, diagnosePull(err, stagingFailed))
		return
	}
	if path != "" {
		defer os.RemoveAll(filepath.Dir(path))
	}
	signed, err := w.signDescriptor(ctx, descriptor)
	if errors.Is(err, errWorkerRevoked) {
		writePullError(resp, deniedPull)
		return
	}
	if err != nil {
		writePullError(resp, diagnosePull(err, layerSigning))
		return
	}
	resp.Header().Set(descriptorHeader, base64.RawURLEncoding.EncodeToString(signed))
	resp.Header().Set("Docker-Content-Digest", descriptor.Blob.String())
	if path == "" {
		resp.WriteHeader(http.StatusNoContent)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writePullError(resp, scratchIO)
		return
	}
	defer f.Close()
	record, err := w.recovery.seal(descriptor.DiffID, recoveryPayload{Descriptor: signed, MediaType: mediaType})
	if err != nil {
		writePullError(resp, layerRecovery)
		return
	}
	resp.Header().Set(recoveryHeader, base64.RawURLEncoding.EncodeToString(record))
	http.ServeContent(idleResponseWriter{ResponseWriter: resp, idle: transferIdleTimeout}, req, "layer.img", time.Time{}, f)
	// A completed transfer should leave a persistent connection usable.
	_ = http.NewResponseController(resp).SetWriteDeadline(time.Time{})
}

func (w *worker) serveResolve(resp http.ResponseWriter, req *http.Request) {
	var resolution imageResolveRequest
	if err := json.NewDecoder(http.MaxBytesReader(resp, req.Body, 16<<10)).Decode(&resolution); err != nil {
		writePullError(resp, invalidPull)
		return
	}
	if w.resolveSlots != nil {
		select {
		case w.resolveSlots <- struct{}{}:
			defer func() { <-w.resolveSlots }()
		default:
			writePullError(resp, workerBusy)
			return
		}
	}
	ctx, cancel := context.WithTimeout(req.Context(), resolveTimeout)
	defer cancel()
	image, err := w.resolveImage(ctx, resolution, func(repository string, digest digest.Digest) bool {
		return w.authorizes(req, repository, digest)
	})
	if err == nil {
		err = w.authorizeOwner(ctx)
	}
	if errors.Is(err, errWorkerAccessDenied) || errors.Is(err, errWorkerRevoked) {
		writePullError(resp, deniedPull)
		return
	}
	if err != nil {
		writePullError(resp, diagnosePull(err, resolutionFailed))
		return
	}
	payload, err := json.Marshal(image)
	if err != nil || len(payload) > maxResolutionResponse {
		writePullError(resp, workerProtocol)
		return
	}
	resp.Header().Set("Content-Type", "application/json")
	writer := idleResponseWriter{ResponseWriter: resp, idle: transferIdleTimeout}
	if _, err := writer.Write(payload); err != nil {
		log.Print("could not send the image resolution response")
	}
	_ = http.NewResponseController(resp).SetWriteDeadline(time.Time{})
}

func (w *worker) prepare(ctx context.Context, layer layerRequest) (layerDescriptor, string, string, error) {
	var descriptor layerDescriptor
	ref, err := docker.ParseDockerRef(layer.Image)
	if err != nil || docker.Domain(ref) != w.registry {
		return descriptor, "", "", deniedPull
	}
	for _, d := range []digest.Digest{layer.Manifest, layer.Layer, layer.ChainID} {
		if !validWorkerDigest(d) {
			return descriptor, "", "", invalidPull
		}
	}
	if (layer.Backing == "") != (len(layer.Recovery) == 0) ||
		(layer.Backing != "" && !validWorkerDigest(layer.Backing)) {
		return descriptor, "", "", fmt.Errorf("a cached backing requires its authenticated recovery record")
	}
	pinned := ref.Name() + "@" + layer.Manifest.String()
	pinnedRef, err := docker.ParseDockerRef(pinned)
	if err != nil {
		return descriptor, "", "", err
	}
	authfile, cleanup, err := w.registryAuthFile(ctx)
	if err != nil {
		return descriptor, "", "", fmt.Errorf("%w: %w", registryAccess, err)
	}
	defer cleanup()
	subject, err := sourceSignatureSubject(layer.Manifest, layer.SourceIndexes)
	if err != nil {
		return descriptor, "", "", err
	}
	if original, ok := ref.(docker.Canonical); ok && original.Digest() != subject {
		return descriptor, "", "", fmt.Errorf("source image digest does not match manifest or index proof")
	}
	if err := w.verifySourcePolicy(ctx, pinnedRef, authfile, layer.SourceIndexes...); err != nil {
		return descriptor, "", "", fmt.Errorf("%w: %w", publisherCheck, err)
	}
	image, err := w.inspectImage(ctx, "docker://"+pinned, layer.Manifest, authfile)
	if err != nil {
		return descriptor, "", "", fmt.Errorf("%w: %w", registryMetadata, err)
	}
	for i, source := range image.Layers {
		if source.Digest == layer.Layer && image.chains[i] == layer.ChainID {
			descriptor = layerDescriptor{
				Version: 1, Manifest: layer.Manifest, Layer: source.Digest, ChainID: layer.ChainID,
				KeyRef:        w.keyRef(image.DiffIDs[i]),
				preparedLayer: preparedLayer{DiffID: image.DiffIDs[i], Config: image.config, Index: i, Count: len(image.Layers)},
			}
			path, err := w.prepareImageLayer(ctx, pinned, layer, source, &descriptor, authfile)
			return descriptor, path, source.MediaType, err
		}
	}
	return descriptor, "", "", fmt.Errorf("manifest does not contain the requested layer and chain ID")
}
