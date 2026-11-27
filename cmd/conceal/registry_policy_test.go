// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fidencio/conceal/internal/registryaccess"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestRegistryContainment(t *testing.T) {
	var unexpected, allowedTokens, allowedStorage atomic.Int32
	var redirectToken atomic.Bool
	capture := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, _ *http.Request) {
		unexpected.Add(1)
		resp.WriteHeader(http.StatusOK)
	}))
	defer capture.Close()
	const layer = "OCI test bytes"
	blob := digest.FromString(layer)
	storage := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Header.Get("Referer") != "" {
			t.Error("credentials reached storage")
		}
		allowedStorage.Add(1)
		io.WriteString(resp, layer)
	}))
	defer storage.Close()
	tokens := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/token" {
			t.Errorf("unapproved token path reached server: %s", req.URL.Path)
		}
		allowedTokens.Add(1)
		if redirectToken.Load() {
			http.Redirect(resp, req, capture.URL+"/token", http.StatusTemporaryRedirect)
			return
		}
		io.WriteString(resp, `{"token":"registry-session-token","access_token":"registry-session-token"}`)
	}))
	defer tokens.Close()
	var breakToken, breakStorage atomic.Bool
	config := fmt.Sprintf(`{"rootfs":{"type":"layers","diff_ids":[%q]}}`, blob)
	configID := digest.FromString(config)
	metadata := fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`,
		ocispec.MediaTypeImageConfig, configID, len(config), ocispec.MediaTypeImageLayer, blob, len(layer))
	manifest := digest.FromString(metadata)
	registry := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		realm := tokens.URL + "/token"
		if breakToken.Load() {
			realm = capture.URL + "/token"
		}
		if req.Header.Get("Authorization") != "Bearer registry-session-token" {
			resp.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="fixture",scope="repository:source:pull"`, realm))
			resp.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(req.URL.Path, "/manifests/") {
			resp.Header().Set("Docker-Content-Digest", manifest.String())
			resp.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			resp.Header().Set("Content-Length", strconv.Itoa(len(metadata)))
			if req.Method != http.MethodHead {
				io.WriteString(resp, metadata)
			}
			return
		}
		if strings.HasSuffix(req.URL.Path, "/blobs/"+configID.String()) {
			io.WriteString(resp, config)
			return
		}
		destination := storage.URL + "/fixture"
		if breakStorage.Load() {
			destination = capture.URL + "/fixture"
		}
		http.Redirect(resp, req, destination, http.StatusTemporaryRedirect)
	}))
	defer registry.Close()
	authority := strings.TrimPrefix(registry.URL, "https://")
	policy, err := registryaccess.New(authority, registryaccess.Policy{
		TokenURLs: []string{tokens.URL + "/token"}, StorageOrigins: []string{storage.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	for _, server := range []*httptest.Server{registry, tokens, storage, capture} {
		roots.AddCert(server.Certificate())
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	defer transport.CloseIdleConnections()
	auth := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(auth, fmt.Appendf(nil, `{"auths":{%q:{"auth":"dXNlcjpmaXh0dXJl"}}}`, authority+"/source"), 0600); err != nil {
		t.Fatal(err)
	}
	w := &worker{registry: authority, registryNetwork: policy, registryTransport: transport}
	pinned := authority + "/source@" + manifest.String()
	got, err := w.registryMetadata(t.Context(), pinned, auth, nil)
	if err != nil || string(got) != metadata {
		t.Fatalf("approved registry metadata: %s, %v", got, err)
	}
	image, err := w.inspectImage(t.Context(), "docker://"+pinned, manifest, auth)
	if err != nil || string(image.Config) != config || len(image.DiffIDs) != 1 || image.DiffIDs[0] != blob {
		t.Fatalf("approved image config resolution: %s, %v", image.Config, err)
	}
	desc := ocispec.Descriptor{Digest: blob, Size: int64(len(layer)), MediaType: ocispec.MediaTypeImageLayer}
	var result bytes.Buffer
	if err := w.fetchLayer(t.Context(), pinned, desc, blob, &result, auth); err != nil || result.String() != layer {
		t.Fatalf("approved storage: %s, %v", &result, err)
	}
	if allowedTokens.Load() == 0 || allowedStorage.Load() == 0 {
		t.Fatal("fixture missed authorized token or storage path")
	}
	breakStorage.Store(true)
	if err := w.fetchLayer(t.Context(), pinned, desc, blob, io.Discard, auth); err == nil {
		t.Fatal("accepted an unapproved blob redirect")
	}
	breakToken.Store(true)
	if _, err := w.registryMetadata(t.Context(), pinned, auth, nil); err == nil {
		t.Fatal("accepted an unapproved token service")
	}
	breakToken.Store(false)
	redirectToken.Store(true)
	if _, err := w.registryMetadata(t.Context(), pinned, auth, nil); err == nil {
		t.Fatal("followed a token redirect that could forward the credential-bearing POST")
	}
	if calls := unexpected.Load(); calls != 0 {
		t.Fatalf("unapproved server received %d requests", calls)
	}
}

func TestExpandedLayerLimit(t *testing.T) {
	plain := bytes.Repeat([]byte{0}, 16<<10)
	var encoded bytes.Buffer
	gzipWriter := gzip.NewWriter(&encoded)
	if _, err := gzipWriter.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	raw := encoded.Bytes()
	w := &worker{maxLayerBytes: 512}
	desc := ocispec.Descriptor{
		Digest: digest.FromBytes(raw), Size: int64(len(raw)), MediaType: ocispec.MediaTypeImageLayerGzip,
	}
	var output bytes.Buffer
	if err := w.verifyLayer(t.Context(), bytes.NewReader(raw), desc, digest.FromBytes(plain), &output); err == nil || output.Len() != 512 {
		t.Fatalf("compressed layer reached %d expanded bytes, err=%v", output.Len(), err)
	}
	w.maxLayerBytes = int64(len(plain))
	if err := w.verifyLayer(t.Context(), bytes.NewReader(raw), desc, digest.FromBytes(plain), io.Discard); err != nil {
		t.Fatalf("layer at the exact size limit: %v", err)
	}
	truncated := raw[:len(raw)-8]
	desc.Digest, desc.Size = digest.FromBytes(truncated), int64(len(truncated))
	if err := w.verifyLayer(t.Context(), bytes.NewReader(truncated), desc, digest.FromBytes(plain), io.Discard); err == nil {
		t.Fatal("accepted a truncated gzip trailer")
	}
}

func TestLayerArchiveValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entry   string
		size    int64
		wantErr bool
	}{
		{"valid", "./model/weights", 32, false},
		{"absolute", "/outside", 0, true},
		{"parent", "model/../../outside", 0, true},
		{"logical size", "model/weights", 128, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "layer")
			if err != nil {
				t.Fatal(err)
			}
			archive := tar.NewWriter(f)
			if err := archive.WriteHeader(&tar.Header{Name: tc.entry, Size: tc.size, Mode: 0600}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write(make([]byte, tc.size)); err != nil {
				t.Fatal(err)
			}
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := verifyLayerArchive(t.Context(), f.Name(), 64); (err != nil) != tc.wantErr {
				t.Fatalf("layer archive validation: %v", err)
			}
		})
	}
}
