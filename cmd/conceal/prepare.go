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
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
)

type layerRequest struct {
	Image    string        `json:"image"`
	Manifest digest.Digest `json:"manifest"`
	Layer    digest.Digest `json:"layer"`
	ChainID  digest.Digest `json:"chain_id"`
	Backing  digest.Digest `json:"backing,omitempty"`
	Recovery []byte        `json:"recovery,omitempty"`
}

type preparationClient struct {
	root     string
	endpoint *url.URL
	http     *http.Client
	key      ed25519.PublicKey
}

func newPreparationClient(root, endpoint string, client *http.Client, key ed25519.PublicKey) (*preparationClient, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("preparation endpoint must be an HTTPS URL without embedded credentials")
	}
	return &preparationClient{root: root, endpoint: u, http: client, key: key}, nil
}

func (c *preparationClient) post(ctx context.Context, endpoint string, input any) (*http.Response, error) {
	body, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact preparation worker: %w", err)
	}
	return resp, nil
}

func (c *preparationClient) resolve(ctx context.Context, req imageResolveRequest) (imageResolution, error) {
	var result imageResolution
	endpoint := *c.endpoint
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/resolve"
	resp, err := c.post(ctx, endpoint.String(), req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("resolve image: preparation worker returned status %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, maxResolutionResponse)).Decode(&result)
	return result, err
}

func (c *preparationClient) prepare(ctx context.Context, layer layerRequest, recoveryID digest.Digest) error {
	for _, d := range []digest.Digest{layer.Manifest, layer.Layer, layer.ChainID} {
		if err := d.Validate(); err != nil || d.Algorithm() != digest.SHA256 {
			return fmt.Errorf("missing or invalid OCI digest in preparation request: %w", errdefs.ErrInvalidArgument)
		}
	}
	if layer.Image == "" {
		return fmt.Errorf("missing OCI image reference: %w", errdefs.ErrInvalidArgument)
	}
	resp, err := c.post(ctx, c.endpoint.String(), layer)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	wantStatus := http.StatusOK
	if layer.Backing != "" {
		wantStatus = http.StatusNoContent
	}
	if resp.StatusCode != wantStatus {
		return fmt.Errorf("preparation worker returned status %d: %w", resp.StatusCode, errdefs.ErrUnavailable)
	}
	d, err := digest.Parse(resp.Header.Get("Docker-Content-Digest"))
	if err != nil || d.Algorithm() != digest.SHA256 {
		return fmt.Errorf("invalid backing file digest from worker: %w", errdefs.ErrFailedPrecondition)
	}
	signed, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(descriptorHeader))
	if err != nil {
		return fmt.Errorf("decode signed layer envelope: %w", err)
	}
	statement, err := decodeLayer(signed, c.key)
	if err != nil {
		return fmt.Errorf("decode layer descriptor: %w", err)
	}
	if statement.Manifest != layer.Manifest || statement.Layer != layer.Layer ||
		statement.ChainID != layer.ChainID || statement.Blob != d {
		return fmt.Errorf("layer descriptor differs from the request or response: %w", errdefs.ErrFailedPrecondition)
	}
	path, err := blobPath(c.root, d.String())
	if err != nil {
		return err
	}
	if layer.Backing != "" {
		info, err := backingFile(path)
		if err != nil {
			return err
		}
		if d != layer.Backing || info.Size() != statement.Size {
			return fmt.Errorf("descriptor differs from existing backing: %w", errdefs.ErrFailedPrecondition)
		}
	} else {
		record, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(recoveryHeader))
		if err != nil || len(record) == 0 || len(record) > maxRecoveryRecord || !validWorkerDigest(recoveryID) {
			return fmt.Errorf("invalid worker recovery record: %w", errdefs.ErrFailedPrecondition)
		}
		if statement.Size != resp.ContentLength {
			return fmt.Errorf("invalid backing size from worker: %w", errdefs.ErrFailedPrecondition)
		}
		verifier := d.Verifier()
		if err := publish(path, func(w io.Writer) error {
			n, err := io.Copy(io.MultiWriter(w, verifier), resp.Body)
			if err != nil {
				return err
			}
			if n != resp.ContentLength || !verifier.Verified() {
				return fmt.Errorf("backing file differs from worker descriptor: %w", errdefs.ErrFailedPrecondition)
			}
			return nil
		}, true); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(c.root, "recovery"), 0700); err != nil {
			return err
		}
		if err := publish(recoveryPath(c.root, recoveryID), func(w io.Writer) error {
			return json.NewEncoder(w).Encode(recoveryEntry{Backing: d, Envelope: record})
		}, true); err != nil {
			return err
		}
	}
	descPath := descriptorPath(c.root, layer.Manifest, statement.Index)
	if err := os.MkdirAll(filepath.Dir(descPath), 0700); err != nil {
		return err
	}
	if err := publish(descPath, func(w io.Writer) error {
		_, err := w.Write(signed)
		return err
	}, true); err != nil {
		return err
	}
	return publish(filepath.Join(c.root, "refs", layer.ChainID.Encoded()), func(w io.Writer) error {
		_, err := io.WriteString(w, d.String())
		return err
	}, true)
}

// publish makes complete files visible without replacing a previously published
// object. The worker must return the same ciphertext for a given cache entry.
func publish(path string, write func(io.Writer) error, checkExisting bool) error {
	f, err := ioutil.TempFile(filepath.Dir(path), ".staging-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Chmod(0400); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		if !os.IsExist(err) || !checkExisting {
			return err
		}
		if filepath.Base(filepath.Dir(path)) != "blobs" {
			existing, err := ioutil.ReadFile(path)
			if err != nil {
				return err
			}
			proposed, err := ioutil.ReadFile(f.Name())
			if err != nil {
				return err
			}
			if !bytes.Equal(existing, proposed) {
				return fmt.Errorf("conflicting backing file for %s: %w", filepath.Base(path), errdefs.ErrFailedPrecondition)
			}
		}
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// preparationTransport preserves the same TLS identity for both runtime integrations.
func preparationTransport(caPath, certPath, keyPath string) (*http.Transport, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("load preparation worker CA: %w", err)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("preparation worker CA contains no PEM certificates")
		}
	}
	transport.TLSClientConfig = tlsConfig
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, fmt.Errorf("preparation client certificate and key must be configured together")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load preparation client identity: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return transport, nil
}
