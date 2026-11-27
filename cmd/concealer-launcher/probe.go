// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func certificates(raw string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := strings.TrimSpace(raw); rest != ""; {
		block, tail := pem.Decode([]byte(rest))
		if !strings.HasPrefix(rest, "-----BEGIN CERTIFICATE-----") || block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("expected public PEM certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid public certificate")
		}
		certs = append(certs, cert)
		rest = strings.TrimSpace(string(tail))
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("missing public certificate")
	}
	return certs, nil
}

func (s settings) probeTLS() (*tls.Config, error) {
	roots, err := certificates(s.TLS.CAPEM)
	if err != nil {
		return nil, fmt.Errorf("worker CA: %w", err)
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	return &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}, nil
}

func (s settings) probe() error {
	config, err := s.probeTLS()
	if err != nil {
		return err
	}
	client := http.Client{
		Transport:     &http.Transport{TLSClientConfig: config, DisableKeepAlives: true},
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/healthz", s.VM.HostPort))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the attested preparation API is not ready")
	}
	return nil
}
