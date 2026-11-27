// SPDX-License-Identifier: Apache-2.0

// Package workeraccess validates the owner policy carried in the measured guest.
package workeraccess

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

type Policy struct {
	ClientCAPEM string  `json:"clientCAPEM"`
	Grants      []Grant `json:"grants"`
}

type Grant struct {
	ClientSPKISHA256 string   `json:"clientSPKISHA256"`
	Repository       string   `json:"repository"`
	Digests          []string `json:"digests"`
}

var (
	hash       = regexp.MustCompile(`^[a-f0-9]{64}$`)
	repository = regexp.MustCompile(`^[a-zA-Z0-9.:[\]-]+/[a-z0-9_./-]+$`)
)

func (p Policy) ClientCAs() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(p.ClientCAPEM)) || len(p.Grants) == 0 {
		return nil, fmt.Errorf("worker authorization requires a client CA and at least one grant")
	}
	for i, grant := range p.Grants {
		if !hash.MatchString(grant.ClientSPKISHA256) || !repository.MatchString(grant.Repository) || len(grant.Digests) == 0 {
			return nil, fmt.Errorf("invalid worker authorization grant %d", i+1)
		}
		for _, digest := range grant.Digests {
			if !strings.HasPrefix(digest, "sha256:") || !hash.MatchString(strings.TrimPrefix(digest, "sha256:")) {
				return nil, fmt.Errorf("invalid digest in worker authorization grant %d", i+1)
			}
		}
	}
	return pool, nil
}

func (p Policy) Allows(client *x509.Certificate, repository, digest string) bool {
	if client == nil {
		return false
	}
	sum := sha256.Sum256(client.RawSubjectPublicKeyInfo)
	identity := hex.EncodeToString(sum[:])
	for _, grant := range p.Grants {
		if grant.ClientSPKISHA256 != identity || grant.Repository != repository {
			continue
		}
		for _, allowed := range grant.Digests {
			if allowed == digest {
				return true
			}
		}
	}
	return false
}
