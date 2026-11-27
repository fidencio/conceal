// SPDX-License-Identifier: Apache-2.0

package workervault

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"regexp"
)

type Config struct {
	URL              string `json:"url"`
	CAPEM            string `json:"caPEM"`
	TokenURI         string `json:"tokenURI"`
	RecoveryKeyURI   string `json:"recoveryKeyURI"`
	TransitSignPath  string `json:"transitSignPath"`
	PKISignPath      string `json:"pkiSignPath"`
	SigningPublicPEM string `json:"signingPublicKeyPEM"`
}

var (
	resourceURI = regexp.MustCompile(`^kbs:///[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
	signPath    = regexp.MustCompile(`^[a-zA-Z0-9_-]+/sign/[a-zA-Z0-9_.-]+$`)
)

func (c Config) CA() (*x509.CertPool, error) {
	origin, err := url.Parse(c.URL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, fmt.Errorf("Vault URL must be a verified HTTPS origin")
	}
	if !resourceURI.MatchString(c.TokenURI) || !resourceURI.MatchString(c.RecoveryKeyURI) || c.TokenURI == c.RecoveryKeyURI {
		return nil, fmt.Errorf("Vault token and recovery key require distinct Trustee resource URIs")
	}
	if !signPath.MatchString(c.TransitSignPath) || !signPath.MatchString(c.PKISignPath) || c.TransitSignPath == c.PKISignPath {
		return nil, fmt.Errorf("Vault requires distinct Transit and PKI sign paths")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
		return nil, fmt.Errorf("Vault requires a trusted CA certificate")
	}
	return pool, nil
}
