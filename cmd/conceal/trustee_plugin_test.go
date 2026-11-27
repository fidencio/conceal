// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fidencio/conceal/internal/kbsplugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestExternalTrusteeLayerKeyCompatibility(t *testing.T) {
	root := bytes.Repeat([]byte{0x42}, 32)
	plugin := &externalTrusteePlugin{repositories: map[string]externalTrusteeKeys{
		"models-v1": {layerRoot: root}, "models-v2": {layerRoot: root},
	}}
	request := &kbsplugin.PluginRequest{
		Method: "GET", Path: []string{"_resource", "models-v1", "confidential-layer", strings.Repeat("ab", 32)},
	}
	ctx := context.Background()
	key, err := plugin.Handle(ctx, request)
	const expected = "4a3a60309d7254fa6e86a2a6f67a14de0a447b7db2eee85a86d34f1e40fefa85"
	if err != nil || hex.EncodeToString(key.GetBody()) != expected {
		t.Fatalf("derived key differs from the original Trustee contract: %v", err)
	}
	request.Path[1] = "models-v2"
	second, err := plugin.Handle(ctx, request)
	if err != nil || bytes.Equal(key.GetBody(), second.GetBody()) {
		t.Fatalf("repository generations must derive different keys: %v", err)
	}
	request.Path[3] = strings.Repeat("AB", 32)
	if _, err := plugin.Handle(ctx, request); status.Code(err) != codes.NotFound {
		t.Fatalf("expected noncanonical DiffID to be denied: %v", err)
	}
}

func TestExternalTrusteeSignsOnlyItsRepository(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	plugin := &externalTrusteePlugin{repositories: map[string]externalTrusteeKeys{
		"example-v1": {descriptor: key}, "other-v1": {descriptor: key},
	}}
	payload, err := os.ReadFile("../../api/examples/descriptor-payload.json")
	if err != nil {
		t.Fatal(err)
	}
	request := &kbsplugin.PluginRequest{Method: "POST", Path: []string{"example-v1", "sign"}, Body: payload}
	ctx := context.Background()
	signed, err := plugin.Handle(ctx, request)
	if err != nil || !ed25519.Verify(public, append([]byte(descriptorDomain), payload...), signed.GetBody()) {
		t.Fatalf("external authority signature did not verify: %v", err)
	}
	request.Path[0] = "other-v1"
	if _, err := plugin.Handle(ctx, request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected foreign repository to be denied: %v", err)
	}
	auth, err := plugin.ValidateAuth(ctx, &kbsplugin.ValidateAuthRequest{})
	if err != nil || auth.GetRequiresAdminAuth() {
		t.Fatalf("worker operations must use attestation and policy: %v", err)
	}
	encrypt, err := plugin.NeedsEncryption(ctx, &kbsplugin.NeedsEncryptionRequest{})
	if err != nil || !encrypt.GetRequiresPayloadEncryption() {
		t.Fatalf("worker operations must use attested encryption: %v", err)
	}
}

func TestExternalTrusteeCertificateUsesApprovedProfile(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	caPublic, caKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(nil, ca, ca, caPublic, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "untrusted client subject"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]string{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := externalTrusteeKeys{ca: ca, caKey: caKey}
	body, err := keys.certificate(request, now)
	if err != nil {
		t.Fatal(err)
	}
	var response workerCertificateResponse
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(response.Certificate))
	if block == nil {
		t.Fatal("worker certificate is missing")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1", CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if !public.Equal(leaf.PublicKey) || leaf.Subject.CommonName != "concealer" ||
		leaf.IsCA || !leaf.NotAfter.Equal(now.Add(10*time.Minute)) {
		t.Fatal("certificate does not match the approved worker profile")
	}
}
