// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/containerd/ttrpc"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/fidencio/conceal/internal/workertrustee"
)

type workerAuthority interface {
	authorize(context.Context) error
	sign(context.Context, layerDescriptor) ([]byte, error)
	certificate(context.Context) (*tls.Certificate, error)
}

type workerTrustee struct {
	config   workertrustee.Config
	client   *http.Client
	getToken func(context.Context) (attestationToken, error)
	verifier ed25519.PublicKey
	workerCertificateCache
}

type attestationToken struct {
	Token      string `json:"token"`
	TEEKeypair string `json:"tee_keypair"`
}

func newWorkerTrustee(path, repository string) (*workerTrustee, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Trustee worker authority settings: %w", err)
	}
	var config workertrustee.Config
	if err := json.Unmarshal(raw, &config); err != nil || config.Repository != repository {
		return nil, fmt.Errorf("invalid Trustee worker authority settings")
	}
	roots, err := config.CA()
	if err != nil {
		return nil, err
	}
	verifier, err := decodeVerifierKey([]byte(config.SigningPublicPEM))
	if err != nil {
		return nil, fmt.Errorf("Trustee worker verifier: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &workerTrustee{
		config: config, verifier: verifier, getToken: trusteeAttestationToken,
		client: &http.Client{
			Transport: transport, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func trusteeAttestationToken(ctx context.Context) (attestationToken, error) {
	const socket = "/run/confidential-containers/attestation-agent/attestation-agent.sock"
	var token attestationToken
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return token, err
	}
	client := ttrpc.NewClient(conn)
	defer client.Close()
	// GetTokenRequest and GetTokenResponse have the same wire fields as the
	// protobuf string and bytes wrappers, respectively.
	var response wrapperspb.BytesValue
	if err := client.Call(ctx, "attestation_agent.AttestationAgentService", "GetToken", wrapperspb.String("kbs"), &response); err != nil {
		return token, err
	}
	defer clear(response.Value)
	if err := json.Unmarshal(response.Value, &token); err != nil {
		return attestationToken{}, fmt.Errorf("invalid Trustee attestation agent response")
	}
	return token, nil
}

func (t *workerTrustee) call(ctx context.Context, op string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	token, err := t.getToken(ctx)
	if err != nil || token.Token == "" || strings.ContainsAny(token.Token, " \t\r\n") {
		return nil, fmt.Errorf("%w: fresh Trustee attestation session unavailable", errWorkerRevoked)
	}
	block, tail := pem.Decode([]byte(token.TEEKeypair))
	if block == nil || len(bytes.TrimSpace(tail)) != 0 {
		return nil, fmt.Errorf("invalid Trustee attestation session key")
	}
	defer clear(block.Bytes)
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	switch key.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey:
	default:
		return nil, fmt.Errorf("invalid Trustee attestation session key")
	}
	if err != nil {
		return nil, fmt.Errorf("invalid Trustee attestation session key")
	}
	route := "concealer-worker"
	if t.config.ExternalPlugin != "" {
		route = "external/" + t.config.ExternalPlugin
	}
	endpoint := strings.TrimSuffix(t.config.URL, "/") + "/kbs/v0/" + route + "/" + t.config.Repository + "/" + op
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token.Token)
	response, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact Trustee worker authority: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errWorkerRevoked
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("Trustee worker authority returned HTTP %d", response.StatusCode)
	}
	const maxSize = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return nil, fmt.Errorf("invalid Trustee worker authority response")
	}
	envelope, err := jose.ParseEncryptedJSON(string(raw),
		[]jose.KeyAlgorithm{jose.ECDH_ES_A256KW, jose.RSA_OAEP_256},
		[]jose.ContentEncryption{jose.A256GCM},
	)
	if err != nil {
		return nil, fmt.Errorf("invalid Trustee worker authority encryption")
	}
	plaintext, err := envelope.Decrypt(key)
	if err != nil {
		return nil, fmt.Errorf("Trustee worker authority response did not decrypt for this session")
	}
	return plaintext, nil
}

func (t *workerTrustee) authorize(ctx context.Context) error {
	response, err := t.call(ctx, "authorize", nil)
	if err != nil {
		return err
	}
	if !bytes.Equal(response, []byte("ok")) {
		return fmt.Errorf("invalid Trustee worker authorization response")
	}
	return nil
}

func (t *workerTrustee) sign(ctx context.Context, descriptor layerDescriptor) ([]byte, error) {
	if err := descriptor.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(descriptor)
	if err != nil {
		return nil, err
	}
	signature, err := t.call(ctx, "sign", payload)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(t.verifier, append([]byte(descriptorDomain), payload...), signature) {
		return nil, fmt.Errorf("Trustee signature does not match the configured Ed25519 verifier")
	}
	return json.Marshal(signedLayer{Payload: payload, Signature: signature})
}

func (t *workerTrustee) certificate(ctx context.Context) (*tls.Certificate, error) {
	return t.workerCertificateCache.get(func(csr string) (workerCertificateResponse, error) {
		var result workerCertificateResponse
		body, err := json.Marshal(map[string]string{"csr": csr})
		if err != nil {
			return result, err
		}
		plaintext, err := t.call(ctx, "certificate", body)
		if err != nil {
			return result, err
		}
		if err := json.Unmarshal(plaintext, &result); err != nil {
			return result, fmt.Errorf("invalid Trustee certificate response")
		}
		return result, nil
	})
}
