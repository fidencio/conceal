// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fidencio/conceal/internal/workeraccess"
	"github.com/fidencio/conceal/internal/workervault"

	"github.com/opencontainers/go-digest"
)

func TestWorkerAuthorization(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the Linux guest's Skopeo policy and subprocess environment")
	}
	clientCA, caKey, caDER := createWorkerAuthCertificate(t, nil, nil, 1)
	approved, approvedKey, approvedDER := createWorkerAuthCertificate(t, clientCA, caKey, 2)
	_, otherKey, otherDER := createWorkerAuthCertificate(t, clientCA, caKey, 3)
	_, untrustedKey, untrustedDER := createWorkerAuthCertificate(t, nil, nil, 4)

	const registry = "registry.example"
	const repository = registry + "/image"
	diffID := digest.FromString("uncompressed")
	layer := digest.FromString("compressed")
	config := fmt.Appendf(nil, `{"rootfs":{"type":"layers","diff_ids":[%q]}}`, diffID)
	manifest := fmt.Appendf(nil, `{"schemaVersion":2,"config":{"digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":1024}]}`, digest.FromBytes(config), len(config), layer)
	manifestID := digest.FromBytes(manifest)
	other := digest.FromString("unapproved")
	index := fmt.Appendf(nil, `{"manifests":[{"digest":%q,"platform":{"os":"linux","architecture":"amd64"}}]}`, other)
	indexID := digest.FromBytes(index)
	policy := workeraccess.Policy{
		ClientCAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		Grants: []workeraccess.Grant{{
			ClientSPKISHA256: fmt.Sprintf("%x", sha256.Sum256(approved.RawSubjectPublicKeyInfo)),
			Repository:       repository, Digests: []string{manifestID.String(), indexID.String()},
		}},
	}
	pool, err := policy.ClientCAs()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	policyDir := filepath.Join(dir, "containers")
	if err := os.Mkdir(policyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(policyDir, "policy.json"),
		[]byte(`{"default":[{"type":"insecureAcceptAnything"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "registry-access")
	skopeo := filepath.Join(dir, "skopeo")
	for name, data := range map[string][]byte{"config": config, "manifest": manifest, "index": index} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
echo access >> "%s"
case "$*" in
  *"%s"*) cat "%s/index" ;;
  *"--config"*) cat "%s/config" ;;
  *) cat "%s/manifest" ;;
esac
`, marker, indexID, dir, dir, dir)
	if err := os.WriteFile(skopeo, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recoveryRoot := make([]byte, 32)
	if _, err := rand.Read(recoveryRoot); err != nil {
		t.Fatal(err)
	}
	recovery, err := recoveryFromRoot(recoveryRoot, "domain")
	if err != nil {
		t.Fatal(err)
	}
	vaultPublic, vaultSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const signPath = "transit/sign/concealer"
	var revoked atomic.Bool
	vaultServer := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		if req.Header.Get("X-Vault-Token") != "fixture-token" || revoked.Load() {
			http.Error(resp, "denied", http.StatusForbidden)
			return
		}
		switch req.URL.Path {
		case "/v1/sys/capabilities-self":
			_ = json.NewEncoder(resp).Encode(map[string][]string{"capabilities": {"update"}})
		case "/v1/" + signPath:
			var input struct{ Input string }
			if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
				http.Error(resp, "bad input", http.StatusBadRequest)
				return
			}
			msg, err := base64.StdEncoding.DecodeString(input.Input)
			if err != nil {
				http.Error(resp, "bad payload", http.StatusBadRequest)
				return
			}
			signature := "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(vaultSigner, msg))
			_ = json.NewEncoder(resp).Encode(map[string]any{"data": map[string]string{"signature": signature}})
		default:
			http.NotFound(resp, req)
		}
	}))
	t.Cleanup(vaultServer.Close)
	w := &worker{
		registry: registry, skopeo: skopeo, access: &policy, keyRepository: "domain",
		recovery: recovery, preparationSlots: make(chan struct{}, 1),
		authority: &workerVault{
			config: workervault.Config{URL: vaultServer.URL, TransitSignPath: signPath},
			client: vaultServer.Client(), verifier: vaultPublic,
			resource: func(context.Context, string) ([]byte, error) { return []byte("fixture-token"), nil },
		},
	}
	server := httptest.NewUnstartedServer(w)
	server.TLS = &tls.Config{ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	server.StartTLS()
	t.Cleanup(server.Close)

	client := func(der []byte, key ed25519.PrivateKey) *http.Client {
		transport := server.Client().Transport.(*http.Transport).Clone()
		if der != nil {
			transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
			}
		}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	anonymous := client(nil, nil)
	allowed := client(approvedDER, approvedKey)
	ungranted := client(otherDER, otherKey)
	untrusted := client(untrustedDER, untrustedKey)

	var lastConnection atomic.Value
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { lastConnection.Store(info.Conn) }}
	post := func(t *testing.T, caller *http.Client, path string, body any) int {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		ctx := httptrace.WithClientTrace(context.Background(), trace)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := caller.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	image := func(repo string, id digest.Digest) string { return repo + "@" + id.String() }
	resolution := func(ref string) map[string]any {
		return map[string]any{"image": ref, "platform": map[string]string{"os": "linux", "architecture": "amd64"}}
	}
	cold := layerRequest{Image: image(repository, manifestID), Manifest: manifestID, Layer: layer, ChainID: diffID}
	cache := cold
	cache.Backing = digest.FromString("cached blob")
	previous, err := signLayer(signing, layerDescriptor{
		Version: 1, Manifest: manifestID, Layer: layer, ChainID: diffID,
		Blob: cache.Backing, KeyRef: w.keyRef(diffID), Size: 4 * verityBlockSize,
		preparedLayer: preparedLayer{
			DiffID: diffID, Config: digest.FromBytes(config), Count: 1,
			Verity: verityInfo{DataBlocks: 3, Root: layer.Encoded(), Salt: diffID.Encoded()}, EROFSVerity: verityInfo{DataBlocks: 1, Root: layer.Encoded(), Salt: diffID.Encoded()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cache.Recovery, err = recovery.seal(diffID, recoveryPayload{
		Descriptor: previous, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherManifest := cold
	otherManifest.Image, otherManifest.Manifest = image(repository, other), other
	conflictingManifest := cold
	conflictingManifest.Image = image(repository, other)
	sameDigestOtherRepo := cold
	sameDigestOtherRepo.Image = image(registry+"/elsewhere", manifestID)
	for _, tc := range []struct {
		name   string
		client *http.Client
		path   string
		body   any
	}{
		{"no cert resolve", anonymous, "/resolve", resolution(cold.Image)},
		{"no cert prepare", anonymous, "/", cold},
		{"ungranted cert recovery", ungranted, "/", cache},
		{"ungranted digest resolve", allowed, "/resolve", resolution(otherManifest.Image)},
		{"ungranted digest prepare", allowed, "/", otherManifest},
		{"ungranted repo", allowed, "/", sameDigestOtherRepo},
		{"mismatched pinned reference", allowed, "/", conflictingManifest},
		{"tag-only resolve", allowed, "/resolve", resolution(repository + ":latest")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := post(t, tc.client, tc.path, tc.body); got != http.StatusForbidden {
				t.Fatalf("got HTTP %d, want 403", got)
			}
		})
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a denied request reached the registry: %v", err)
	}
	resp, err := anonymous.Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("health status %d", resp.StatusCode)
	}
	resp, err = untrusted.Get(server.URL + "/healthz")
	if err == nil {
		resp.Body.Close()
		t.Fatal("untrusted client certificate passed TLS verification")
	}

	if got := post(t, allowed, "/resolve", resolution(image(repository, indexID))); got != http.StatusForbidden {
		t.Fatalf("ungranted index child gave HTTP %d", got)
	}
	if calls, err := os.ReadFile(marker); err != nil || string(calls) != "access\n" {
		t.Fatalf("ungranted child reached the registry: %q, %v", calls, err)
	}
	if got := post(t, allowed, "/resolve", resolution(cold.Image)); got != http.StatusOK {
		t.Fatalf("approved resolution gave HTTP %d", got)
	}
	if got := post(t, allowed, "/", cache); got != http.StatusNoContent {
		t.Fatalf("approved cache recovery gave HTTP %d", got)
	}
	descriptor, err := decodeLayer(previous, signing.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	published, err := w.signDescriptor(t.Context(), descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeLayer(published, vaultPublic); err != nil {
		t.Fatalf("Vault signature failed verification: %v", err)
	}
	before, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	connection := lastConnection.Load()
	revoked.Store(true)
	for _, req := range []struct {
		path string
		body any
	}{
		{"/resolve", resolution(cold.Image)},
		{"/", cold},
		{"/", cache},
	} {
		if got := post(t, allowed, req.path, req.body); got != http.StatusForbidden {
			t.Fatalf("revoked worker gave HTTP %d for %s", got, req.path)
		}
		if lastConnection.Load() != connection {
			t.Fatal("revocation test did not reuse the existing TLS connection")
		}
	}
	if after, err := os.ReadFile(marker); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the revoked worker reached the registry: %v", err)
	}
	if _, err := w.signDescriptor(t.Context(), descriptor); !errors.Is(err, errWorkerRevoked) {
		t.Fatalf("revoked worker tried to sign: %v", err)
	}
}

func createWorkerAuthCertificate(t *testing.T, parent *x509.Certificate, parentKey ed25519.PrivateKey, id int64) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(id), Subject: pkix.Name{CommonName: fmt.Sprintf("client-%d", id)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if parent == nil {
		cert.IsCA, cert.BasicConstraintsValid = true, true
		cert.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = cert, key
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, key, raw
}
