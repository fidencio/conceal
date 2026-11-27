// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fidencio/conceal/internal/workervault"
)

var errWorkerRevoked = errors.New("worker owner authorization denied")

type workerVault struct {
	config   workervault.Config
	client   *http.Client
	resource func(context.Context, string) ([]byte, error)
	verifier ed25519.PublicKey

	workerCertificateCache
}

func newWorkerVault(path string, resource func(context.Context, string) ([]byte, error)) (*workerVault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read worker Vault settings: %w", err)
	}
	var config workervault.Config
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, fmt.Errorf("invalid worker Vault settings")
	}
	ca, err := config.CA()
	if err != nil {
		return nil, err
	}
	verifier, err := decodeVerifierKey([]byte(config.SigningPublicPEM))
	if err != nil {
		return nil, fmt.Errorf("worker Vault verifier: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}
	return &workerVault{
		config: config, resource: resource, verifier: verifier,
		client: &http.Client{
			Transport: transport, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (v *workerVault) call(ctx context.Context, path string, payload, result any) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	token, err := v.resource(ctx, v.config.TokenURI)
	if err != nil {
		return fmt.Errorf("%w: fresh Vault credential unavailable", errWorkerRevoked)
	}
	defer clear(token)
	token = bytes.TrimSpace(token)
	if len(token) == 0 || len(token) > 4096 || bytes.ContainsAny(token, " \t\r\n") {
		return fmt.Errorf("invalid Vault credential")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(v.config.URL, "/")+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", string(token))
	response, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("contact owner Vault: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized {
		return errWorkerRevoked
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("owner Vault returned HTTP %d", response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result)
}

func (v *workerVault) authorize(ctx context.Context) error {
	// Vault evaluates the token and its current policy on every call.
	var result struct {
		Capabilities []string            `json:"capabilities"`
		Data         map[string][]string `json:"data"`
	}
	err := v.call(ctx, "sys/capabilities-self", map[string][]string{"paths": {v.config.TransitSignPath}}, &result)
	if err != nil {
		return err
	}
	caps := append(result.Capabilities, result.Data[v.config.TransitSignPath]...)
	if slices.Contains(caps, "deny") || !slices.Contains(caps, "update") {
		return errWorkerRevoked
	}
	return nil
}

func (v *workerVault) sign(ctx context.Context, descriptor layerDescriptor) ([]byte, error) {
	if err := descriptor.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(descriptor)
	if err != nil {
		return nil, err
	}
	message := append([]byte(descriptorDomain), payload...)
	var result struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := v.call(ctx, v.config.TransitSignPath, map[string]string{"input": base64.StdEncoding.EncodeToString(message)}, &result); err != nil {
		return nil, err
	}
	fields := strings.Split(result.Data.Signature, ":")
	if len(fields) != 3 || fields[0] != "vault" {
		return nil, fmt.Errorf("invalid Vault signature envelope")
	}
	signature, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil || !ed25519.Verify(v.verifier, message, signature) {
		return nil, fmt.Errorf("Vault signature does not match the configured Ed25519 verifier")
	}
	return json.Marshal(signedLayer{Payload: payload, Signature: signature})
}

const workerCertificateTTL = 10 * time.Minute

type workerCertificateResponse struct {
	Certificate string   `json:"certificate"`
	CAChain     []string `json:"ca_chain"`
}

type workerCertificateCache struct {
	mu   sync.Mutex
	cert *tls.Certificate
}

func (v *workerVault) certificate(ctx context.Context) (*tls.Certificate, error) {
	return v.workerCertificateCache.get(func(csr string) (workerCertificateResponse, error) {
		var result struct {
			Data workerCertificateResponse `json:"data"`
		}
		payload := map[string]string{"csr": csr, "ttl": "10m", "common_name": "concealer", "ip_sans": "127.0.0.1"}
		err := v.call(ctx, v.config.PKISignPath, payload, &result)
		return result.Data, err
	})
}

func (v *workerCertificateCache) get(issue func(string) (workerCertificateResponse, error)) (*tls.Certificate, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cert != nil && time.Until(v.cert.Leaf.NotAfter) > time.Minute {
		return v.cert, nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "concealer"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}, key)
	if err != nil {
		clear(key)
		return nil, err
	}
	result, err := issue(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	if err != nil {
		clear(key)
		return nil, err
	}
	chain := make([][]byte, 0, 1+len(result.CAChain))
	for _, raw := range append([]string{result.Certificate}, result.CAChain...) {
		block, _ := pem.Decode([]byte(raw))
		if block == nil || block.Type != "CERTIFICATE" {
			clear(key)
			return nil, fmt.Errorf("invalid worker certificate from worker authority")
		}
		chain = append(chain, block.Bytes)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	now := time.Now()
	if err != nil || leaf.VerifyHostname("127.0.0.1") != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.NotAfter.After(now.Add(workerCertificateTTL+30*time.Second)) ||
		!key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		clear(key)
		return nil, fmt.Errorf("worker authority returned a certificate outside the worker identity or lifetime policy")
	}
	v.cert = &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}
	return v.cert, nil
}
