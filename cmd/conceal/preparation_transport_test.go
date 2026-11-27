// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPreparationTransportClientIdentity(t *testing.T) {
	ca, caKey, caDER := createWorkerAuthCertificate(t, nil, nil, 71)
	_, key, certificate := createWorkerAuthCertificate(t, ca, caKey, 72)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			t.Error("request has no verified client identity")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()

	dir := t.TempDir()
	serverCA := filepath.Join(dir, "server.pem")
	clientCert := filepath.Join(dir, "client.pem")
	clientKey := filepath.Join(dir, "client.key")
	wrongCA := filepath.Join(dir, "other.pem")
	private, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	for path, block := range map[string]*pem.Block{
		serverCA:   {Type: "CERTIFICATE", Bytes: server.Certificate().Raw},
		clientCert: {Type: "CERTIFICATE", Bytes: certificate},
		clientKey:  {Type: "PRIVATE KEY", Bytes: private},
		wrongCA:    {Type: "CERTIFICATE", Bytes: caDER},
	} {
		must(t, os.WriteFile(path, pem.EncodeToMemory(block), 0600))
	}
	for _, tc := range []struct {
		name, ca, cert, key string
		allowed             bool
	}{
		{"authorized identity", serverCA, clientCert, clientKey, true},
		{"no client identity", serverCA, "", "", false},
		{"untrusted server", wrongCA, clientCert, clientKey, false},
		{"incomplete identity", serverCA, clientCert, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport, err := preparationTransport(tc.ca, tc.cert, tc.key)
			if err != nil {
				if tc.allowed {
					t.Fatal(err)
				}
				return
			}
			defer transport.CloseIdleConnections()
			response, err := (&http.Client{Transport: transport}).Get(server.URL)
			if err == nil {
				defer response.Body.Close()
			}
			if (err == nil) != tc.allowed {
				t.Fatalf("TLS connection allowed=%v, error=%v", tc.allowed, err)
			}
			if err == nil && response.StatusCode != http.StatusNoContent {
				t.Fatalf("unexpected response: %s", response.Status)
			}
		})
	}
}
