// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/opencontainers/go-digest"

	"github.com/fidencio/conceal/internal/workertrustee"
)

func TestTrusteeWorkerAuthority(t *testing.T) {
	ctx := context.Background()
	session, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sessionDER, err := x509.MarshalPKCS8PrivateKey(session)
	if err != nil {
		t.Fatal(err)
	}
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	var allow, wrongRecipient atomic.Bool
	allow.Store(true)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		authorization := req.Header.Get("Authorization")
		if req.Method != http.MethodPost || (authorization != "Bearer fixture-attestation-token" && authorization != "Bearer fixture-attestation-other-node") {
			t.Errorf("unexpected method or authorization header")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !allow.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var payload []byte
		switch req.URL.Path {
		case "/kbs/v0/concealer-worker/domain/authorize":
			payload = []byte("ok")
		case "/kbs/v0/concealer-worker/domain/sign":
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			payload = ed25519.Sign(signer, append([]byte(descriptorDomain), body...))
		default:
			t.Errorf("unexpected worker operation %q", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		recipient := &session.PublicKey
		if authorization == "Bearer fixture-attestation-other-node" {
			recipient = &otherSession.PublicKey
		}
		if wrongRecipient.Load() {
			recipient = &otherSession.PublicKey
		}
		encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES_A256KW, Key: recipient}, nil)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		jwe, err := encrypter.Encrypt(payload)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.WriteString(w, jwe.FullSerialize())
	}))
	defer server.Close()
	config := workertrustee.Config{
		URL: server.URL, Repository: "domain", RecoveryKeyURI: "kbs:///domain/worker-identity/recovery",
		CAPEM:            string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		SigningPublicPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})),
	}
	path := filepath.Join(t.TempDir(), "worker.json")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	worker, err := newWorkerTrustee(path, "domain")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newWorkerTrustee(path, "other"); err == nil {
		t.Fatal("worker accepted a conflicting repository")
	}
	tokenCalls := 0
	worker.getToken = func(context.Context) (attestationToken, error) {
		tokenCalls++
		return attestationToken{
			Token: "fixture-attestation-token", TEEKeypair: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: sessionDER})),
		}, nil
	}
	if err := worker.authorize(ctx); err != nil {
		t.Fatal(err)
	}
	hash := digest.FromString("fixture")
	layer := layerDescriptor{
		Version: 1, Manifest: hash, Layer: hash, ChainID: hash, Blob: hash, Size: 4 * verityBlockSize,
		KeyRef: "kbs:///domain/confidential-layer/" + hash.Encoded(),
		preparedLayer: preparedLayer{
			DiffID: hash, Config: hash, Count: 1,
			Verity: verityInfo{DataBlocks: 3, Root: strings.Repeat("a", 64), Salt: strings.Repeat("b", 64)}, EROFSVerity: verityInfo{DataBlocks: 1, Root: strings.Repeat("a", 64), Salt: strings.Repeat("b", 64)},
		},
	}
	signed, err := worker.sign(ctx, layer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeLayer(signed, public); err != nil {
		t.Fatal(err)
	}
	// Another node has its own attestation session and a different sealed
	// artifact, while using the same authority configuration and image scope.
	// This exercises the client contract against a fixture authority, not a
	// deployed Trustee resource policy or deterministic LUKS construction.
	otherDER, err := x509.MarshalPKCS8PrivateKey(otherSession)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newWorkerTrustee(path, "domain")
	if err != nil {
		t.Fatal(err)
	}
	other.getToken = func(context.Context) (attestationToken, error) {
		return attestationToken{
			Token:      "fixture-attestation-other-node",
			TEEKeypair: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER})),
		}, nil
	}
	if err := other.authorize(ctx); err != nil {
		t.Fatal(err)
	}
	otherLayer := layer
	otherLayer.Blob = digest.FromString("independently sealed artifact on another node")
	otherLayer.Verity.Root = strings.Repeat("c", 64)
	otherSigned, err := other.sign(ctx, otherLayer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := decodeLayer(otherSigned, public)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Manifest != layer.Manifest || verified.DiffID != layer.DiffID ||
		verified.KeyRef != layer.KeyRef || verified.Blob == layer.Blob || verified.Verity.Root == layer.Verity.Root {
		t.Fatal("independent worker descriptor lost its source/key scope or its distinct backing identity")
	}
	wrongRecipient.Store(true)
	if err := worker.authorize(ctx); err == nil {
		t.Fatal("worker accepted a reply for a different attestation session")
	}
	allow.Store(false)
	if err := worker.authorize(ctx); !errors.Is(err, errWorkerRevoked) {
		t.Fatalf("authorize after revocation: %v", err)
	}
	if _, err := other.sign(ctx, otherLayer); !errors.Is(err, errWorkerRevoked) {
		t.Fatalf("other node signed after shared authority revocation: %v", err)
	}
	if _, err := worker.sign(ctx, layer); !errors.Is(err, errWorkerRevoked) {
		t.Fatalf("sign after revocation: %v", err)
	}
	if _, err := worker.certificate(ctx); !errors.Is(err, errWorkerRevoked) {
		t.Fatalf("issue certificate after revocation: %v", err)
	}
	if tokenCalls != 6 {
		t.Fatalf("got %d live session requests, want 6", tokenCalls)
	}
}
