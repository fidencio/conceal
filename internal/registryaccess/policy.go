// SPDX-License-Identifier: Apache-2.0

package registryaccess

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type Policy struct {
	TokenURLs      []string `json:"tokenURLs"`
	StorageOrigins []string `json:"storageOrigins"`
}

type Network struct {
	registry string
	tokens   map[string]bool
	storage  map[string]bool
}

func New(authority string, policy Policy) (*Network, error) {
	registry, err := endpoint("https://"+authority, false)
	if err != nil {
		return nil, fmt.Errorf("invalid registry authority: %w", err)
	}
	n := &Network{registry: origin(registry), tokens: make(map[string]bool), storage: make(map[string]bool)}
	for _, raw := range policy.TokenURLs {
		u, err := endpoint(raw, true)
		if err != nil {
			return nil, fmt.Errorf("invalid token endpoint: %w", err)
		}
		n.tokens[origin(u)+u.EscapedPath()] = true
	}
	for _, raw := range policy.StorageOrigins {
		u, err := endpoint(raw, false)
		if err != nil {
			return nil, fmt.Errorf("invalid storage origin: %w", err)
		}
		if origin(u) == n.registry {
			return nil, fmt.Errorf("storage origin must be distinct from the registry")
		}
		for token := range n.tokens {
			if strings.HasPrefix(token, origin(u)+"/") {
				return nil, fmt.Errorf("storage origin must be distinct from token services")
			}
		}
		n.storage[origin(u)] = true
	}
	return n, nil
}

func endpoint(raw string, token bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery ||
		(token && (u.Path == "" || u.Path == "/" || u.RawPath != "")) ||
		(!token && u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("expected an HTTPS endpoint without credentials, query or fragment")
	}
	return u, nil
}

func origin(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if u.Port() == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return u.Scheme + "://" + host
}

var registryObject = regexp.MustCompile(`^/v2/[a-z0-9_./-]+/(blobs|manifests)/sha256:[a-f0-9]{64}$`)

// Cosign public-key signatures are stored under a deterministic digest-derived
// tag. Permit only that tag shape; arbitrary mutable image tags stay blocked.
var cosignObject = regexp.MustCompile(`^/v2/[a-z0-9_./-]+/manifests/sha256-[a-f0-9]{64}\.sig$`)

func registryRead(req *http.Request) bool {
	return (req.Method == http.MethodGet || req.Method == http.MethodHead) && req.Body == nil &&
		(req.URL.Path == "/v2/" || registryObject.MatchString(req.URL.EscapedPath()) || cosignObject.MatchString(req.URL.EscapedPath()))
}

func (n *Network) Check(req *http.Request) error {
	u := req.URL
	if u.Scheme == "https" && u.User == nil && (req.Host == "" || strings.EqualFold(req.Host, u.Host)) {
		host := origin(u)
		switch {
		case host == n.registry && registryRead(req), n.tokens[host+u.EscapedPath()]:
			return nil
		case n.storage[host] && safeStorageRequest(req):
			return nil
		}
	}
	// Do not include query parameters, which can carry a signed storage URL.
	return fmt.Errorf("registry request destination or credentials are outside the approved policy")
}

func (n *Network) Redirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) >= 5 {
		return fmt.Errorf("registry redirect limit reached")
	}
	first := via[0]
	// A token endpoint must always answer at the explicitly configured URL.
	// A redirected registry response may only lead to approved blob storage.
	if origin(first.URL) != n.registry || !registryRead(first) || !strings.Contains(first.URL.Path, "/blobs/") ||
		!n.storage[origin(req.URL)] ||
		(first.Method != http.MethodGet && first.Method != http.MethodHead) {
		return fmt.Errorf("registry redirect is outside the approved blob storage policy")
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	req.Header.Del("Referer")
	req.Header.Del("Proxy-Authorization")
	return n.Check(req)
}

func safeStorageRequest(req *http.Request) bool {
	return (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		req.Body == nil && req.Header.Get("Authorization") == "" && req.Header.Get("Cookie") == "" &&
		req.Header.Get("Proxy-Authorization") == "" && req.Header.Get("Referer") == ""
}
