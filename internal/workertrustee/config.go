// SPDX-License-Identifier: Apache-2.0

package workertrustee

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type Config struct {
	URL              string `json:"url"`
	CAPEM            string `json:"caPEM"`
	Repository       string `json:"repository"`
	ExternalPlugin   string `json:"externalPlugin,omitempty"`
	RecoveryKeyURI   string `json:"recoveryKeyURI"`
	SigningPublicPEM string `json:"signingPublicKeyPEM"`
}

var (
	repository = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	resourceID = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
)

func (c Config) CA() (*x509.CertPool, error) {
	origin, err := url.Parse(c.URL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, fmt.Errorf("Trustee URL must be a verified HTTPS origin")
	}
	id, ok := strings.CutPrefix(c.RecoveryKeyURI, "kbs:///"+c.Repository+"/worker-identity/")
	if !repository.MatchString(c.Repository) || !ok || !resourceID.MatchString(id) || id == "." || id == ".." {
		return nil, fmt.Errorf("Trustee recovery key must be a worker-identity resource in the configured repository")
	}
	if c.ExternalPlugin != "" && !repository.MatchString(c.ExternalPlugin) {
		return nil, fmt.Errorf("invalid Trustee external plugin name")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
		return nil, fmt.Errorf("Trustee requires a trusted CA certificate")
	}
	return pool, nil
}
