// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"github.com/fidencio/conceal/internal/kbsplugin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const layerKeyDomain = "confidential-snapshotter/erofs-layer-key/v1\x00"

type externalTrusteeConfig struct {
	Listen       string                         `json:"listen"`
	TLSCert      string                         `json:"tlsCertificate"`
	TLSKey       string                         `json:"tlsKey"`
	Repositories map[string]externalTrusteeRepo `json:"repositories"`
}

type externalTrusteeRepo struct {
	DescriptorKey string `json:"descriptorKey"`
	CACertificate string `json:"caCertificate"`
	CAKey         string `json:"caKey"`
	LayerKeyRoot  string `json:"layerKeyRoot,omitempty"`
}

type externalTrusteeKeys struct {
	descriptor ed25519.PrivateKey
	ca         *x509.Certificate
	caKey      ed25519.PrivateKey
	caPEM      string
	layerRoot  []byte
}

type externalTrusteePlugin struct {
	kbsplugin.UnimplementedKbsPluginServer
	repositories map[string]externalTrusteeKeys
}

func decodeExternalJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func loadExternalTrusteeKeys(paths externalTrusteeRepo) (externalTrusteeKeys, error) {
	var keys externalTrusteeKeys
	readKey := func(path string) (ed25519.PrivateKey, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		return workerSigningKey(data)
	}
	var err error
	if keys.descriptor, err = readKey(paths.DescriptorKey); err != nil {
		return keys, err
	}
	if keys.caKey, err = readKey(paths.CAKey); err != nil {
		return keys, err
	}
	data, err := os.ReadFile(paths.CACertificate)
	if err != nil {
		return keys, err
	}
	der, err := decodePEM(data, "CERTIFICATE")
	if err != nil {
		return keys, err
	}
	keys.ca, err = x509.ParseCertificate(der)
	if err != nil {
		return keys, err
	}
	if !keys.ca.IsCA || keys.ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!keys.caKey.Public().(ed25519.PublicKey).Equal(keys.ca.PublicKey) ||
		keys.caKey.Equal(keys.descriptor) {
		return keys, fmt.Errorf("invalid CA or reused signing key")
	}
	keys.caPEM = string(data)
	if paths.LayerKeyRoot != "" {
		keys.layerRoot, err = os.ReadFile(paths.LayerKeyRoot)
		if err != nil {
			return keys, err
		}
		if len(keys.layerRoot) != sha256.Size {
			return keys, fmt.Errorf("layer key root must be exactly 32 bytes")
		}
	}
	return keys, nil
}

func serveExternalTrusteePlugin(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg externalTrusteeConfig
	if err := decodeExternalJSON(raw, &cfg); err != nil {
		return fmt.Errorf("invalid external Trustee plugin configuration: %w", err)
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("external Trustee plugin requires a loopback listener")
	}
	if len(cfg.Repositories) == 0 {
		return fmt.Errorf("external Trustee plugin requires a repository")
	}
	plugin := &externalTrusteePlugin{repositories: make(map[string]externalTrusteeKeys)}
	for repo, paths := range cfg.Repositories {
		if !validKeyRepository(repo) {
			return fmt.Errorf("invalid external Trustee repository")
		}
		keys, err := loadExternalTrusteeKeys(paths)
		if err != nil {
			return fmt.Errorf("load external Trustee repository %q: %w", repo, err)
		}
		plugin.repositories[repo] = keys
	}
	transport, err := credentials.NewServerTLSFromFile(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := grpc.NewServer(grpc.Creds(transport), grpc.MaxRecvMsgSize(8192))
	kbsplugin.RegisterKbsPluginServer(server, plugin)
	return server.Serve(listener)
}

func (p *externalTrusteePlugin) ValidateAuth(context.Context, *kbsplugin.ValidateAuthRequest) (*kbsplugin.ValidateAuthResponse, error) {
	// All requests require attestation and the normal KBS policy.
	return &kbsplugin.ValidateAuthResponse{RequiresAdminAuth: false}, nil
}

func (p *externalTrusteePlugin) NeedsEncryption(context.Context, *kbsplugin.NeedsEncryptionRequest) (*kbsplugin.NeedsEncryptionResponse, error) {
	return &kbsplugin.NeedsEncryptionResponse{RequiresPayloadEncryption: true}, nil
}

func (p *externalTrusteePlugin) Handle(_ context.Context, req *kbsplugin.PluginRequest) (*kbsplugin.PluginResponse, error) {
	body, path, method := req.GetBody(), req.GetPath(), req.GetMethod()
	if len(req.GetQuery()) != 0 || len(body) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "invalid external Trustee request")
	}
	if len(path) == 4 && path[0] == "_resource" && path[2] == "confidential-layer" && method == "GET" && len(body) == 0 {
		return p.layerKey(path[1], path[3])
	}
	if len(path) != 2 || method != "POST" {
		return nil, status.Error(codes.NotFound, "unknown external Trustee operation")
	}
	repo, op := path[0], path[1]
	keys, ok := p.repositories[repo]
	if !ok {
		return nil, status.Error(codes.NotFound, "unknown external Trustee repository")
	}
	switch op {
	case "authorize":
		if len(body) == 0 {
			return &kbsplugin.PluginResponse{Body: []byte("ok")}, nil
		}
	case "sign":
		var d layerDescriptor
		if decodeExternalJSON(body, &d) == nil && d.validate() == nil &&
			d.KeyRef == "kbs:///"+repo+"/confidential-layer/"+d.DiffID.Encoded() {
			return &kbsplugin.PluginResponse{Body: ed25519.Sign(keys.descriptor, append([]byte(descriptorDomain), body...))}, nil
		}
	case "certificate":
		certificate, err := keys.certificate(body, time.Now())
		if err == nil {
			return &kbsplugin.PluginResponse{Body: certificate}, nil
		}
	default:
		return nil, status.Error(codes.NotFound, "unknown external Trustee operation")
	}
	return nil, status.Error(codes.InvalidArgument, "invalid external Trustee operation body")
}

func (p *externalTrusteePlugin) layerKey(repo, diffID string) (*kbsplugin.PluginResponse, error) {
	keys, ok := p.repositories[repo]
	diff, err := hex.DecodeString(diffID)
	if !ok || len(keys.layerRoot) != sha256.Size || err != nil || len(diff) != sha256.Size ||
		diffID != strings.ToLower(diffID) {
		return nil, status.Error(codes.NotFound, "unknown confidential layer resource")
	}
	mac := hmac.New(sha256.New, keys.layerRoot)
	mac.Write([]byte(layerKeyDomain + repo + "\x00"))
	mac.Write(diff)
	return &kbsplugin.PluginResponse{Body: mac.Sum(nil)}, nil
}

func (keys externalTrusteeKeys) certificate(body []byte, now time.Time) ([]byte, error) {
	var request struct {
		CSR string `json:"csr"`
	}
	if err := decodeExternalJSON(body, &request); err != nil {
		return nil, err
	}
	der, err := decodePEM([]byte(request.CSR), "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if csr.PublicKeyAlgorithm != x509.Ed25519 || csr.CheckSignature() != nil {
		return nil, fmt.Errorf("invalid worker CSR")
	}
	start, end := now.Add(-10*time.Second), now.Add(10*time.Minute)
	if keys.ca.NotBefore.After(start) || keys.ca.NotAfter.Before(end) {
		return nil, fmt.Errorf("worker CA validity does not cover certificate lifetime")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "concealer"},
		NotBefore: start, NotAfter: end, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, keys.ca, csr.PublicKey, keys.caKey)
	if err != nil {
		return nil, err
	}
	return json.Marshal(workerCertificateResponse{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})),
		CAChain:     []string{keys.caPEM},
	})
}
