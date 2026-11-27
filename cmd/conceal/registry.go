// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fidencio/conceal/internal/registryaccess"

	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type httpsRegistryTransport struct {
	network *registryaccess.Network
	base    http.RoundTripper
}

func (t httpsRegistryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("registry and token endpoints must use HTTPS")
	}
	if t.network == nil {
		return t.base.RoundTrip(req)
	}
	if err := t.network.Check(req); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	response, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	watchdog := time.AfterFunc(transferIdleTimeout, cancel)
	watchdog.Stop()
	response.Body = &registryBody{ReadCloser: response.Body, cancel: cancel, watchdog: watchdog}
	return response, nil
}

type registryBody struct {
	io.ReadCloser
	cancel   context.CancelFunc
	watchdog *time.Timer
}

func (body *registryBody) Read(p []byte) (int, error) {
	body.watchdog.Reset(transferIdleTimeout)
	defer body.watchdog.Stop()
	return body.ReadCloser.Read(p)
}

func (body *registryBody) Close() error {
	body.watchdog.Stop()
	defer body.cancel()
	return body.ReadCloser.Close()
}

func registryHost(registry string) string {
	if registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return registry
}

func (w *worker) registryResolver(pinned, authfile string) (remotes.Resolver, error) {
	ref, err := reference.ParseDockerRef(pinned)
	if err != nil || reference.Domain(ref) != w.registry {
		return nil, fmt.Errorf("source reference is outside the registry")
	}
	registry := reference.Domain(ref)
	var credential [2]string
	if authfile != "" || w.registryNetwork == nil {
		credential, err = registryCredentials(registry, reference.Path(ref), authfile)
		if err != nil {
			return nil, err
		}
	}
	transport := w.registryTransport
	if transport == nil {
		transport = http.DefaultTransport
	}
	client := &http.Client{Transport: httpsRegistryTransport{network: w.registryNetwork, base: transport}}
	if w.registryNetwork != nil {
		client.CheckRedirect = w.registryNetwork.Redirect
	}
	host := registryHost(registry)
	authorizer := docker.NewDockerAuthorizer(
		docker.WithAuthClient(client),
		docker.WithAuthCreds(func(requestHost string) (string, string, error) {
			if requestHost == host {
				return credential[0], credential[1], nil
			}
			return "", "", nil
		}),
	)
	return docker.NewResolver(docker.ResolverOptions{
		Hosts: func(authority string) ([]docker.RegistryHost, error) {
			if authority != registry {
				return nil, fmt.Errorf("registry resolver refused an unapproved host")
			}
			return []docker.RegistryHost{{
				Host: host, Scheme: "https", Path: "/v2", Client: client, Authorizer: authorizer,
				Capabilities: docker.HostCapabilityPull | docker.HostCapabilityResolve,
			}}, nil
		},
	}), nil
}

func (w *worker) registryMetadata(ctx context.Context, pinned, authfile string, config *ocispec.Descriptor) ([]byte, error) {
	resolver, err := w.registryResolver(pinned, authfile)
	if err != nil {
		return nil, err
	}
	var desc ocispec.Descriptor
	if config == nil {
		_, desc, err = resolver.Resolve(ctx, pinned)
		if err != nil {
			return nil, err
		}
		ref, err := reference.ParseDockerRef(pinned)
		if err != nil || !strings.HasSuffix(ref.String(), "@"+desc.Digest.String()) {
			return nil, fmt.Errorf("registry returned a different manifest digest")
		}
	} else {
		desc = *config
	}
	if desc.Size < 1 || desc.Size > maxRegistryMetadata || len(desc.URLs) != 0 {
		return nil, fmt.Errorf("invalid or oversized registry metadata descriptor")
	}
	fetcher, err := resolver.Fetcher(ctx, pinned)
	if err != nil {
		return nil, err
	}
	data, err := fetcher.Fetch(ctx, desc)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	raw, err := io.ReadAll(io.LimitReader(data, desc.Size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != desc.Size || desc.Digest.Algorithm() != digest.SHA256 || digest.FromBytes(raw) != desc.Digest {
		return nil, fmt.Errorf("registry metadata size or digest mismatch")
	}
	return raw, nil
}

func (w *worker) fetchLayer(ctx context.Context, pinned string, source ocispec.Descriptor, diff digest.Digest, out io.Writer, authfile string) error {
	if err := w.authorizeOwner(ctx); err != nil {
		return err
	}
	if len(source.URLs) != 0 || source.Size < 1 || source.Size > w.layerLimit() {
		return fmt.Errorf("invalid or oversized source layer descriptor")
	}
	resolver, err := w.registryResolver(pinned, authfile)
	if err != nil {
		return err
	}
	fetcher, err := resolver.Fetcher(ctx, pinned)
	if err != nil {
		return err
	}
	blob, err := fetcher.Fetch(ctx, source)
	if err != nil {
		return err
	}
	defer blob.Close()
	return w.verifyLayer(ctx, blob, source, diff, out)
}

func registryCredentials(registry, repo, authfile string) ([2]string, error) {
	var credential [2]string
	var paths []string
	if authfile == "" {
		authfile = os.Getenv("REGISTRY_AUTH_FILE")
	}
	if authfile != "" {
		paths = []string{authfile}
	} else {
		if run := os.Getenv("XDG_RUNTIME_DIR"); run != "" {
			paths = append(paths, filepath.Join(run, "containers", "auth.json"))
		}
		if config, err := os.UserConfigDir(); err == nil {
			paths = append(paths, filepath.Join(config, "containers", "auth.json"))
		}
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, ".docker", "config.json"))
		}
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) && authfile == "" {
			continue
		}
		if err != nil {
			return credential, err
		}
		var config struct {
			Auths map[string]struct {
				Auth          string `json:"auth"`
				IdentityToken string `json:"identitytoken"`
			} `json:"auths"`
		}
		if err := json.Unmarshal(data, &config); err != nil {
			return credential, err
		}
		name := registry + "/" + repo
		for {
			auth := config.Auths[name]
			if name == "docker.io" && auth.Auth == "" && auth.IdentityToken == "" {
				auth = config.Auths["https://index.docker.io/v1/"]
			}
			if auth.IdentityToken != "" {
				return [2]string{"", auth.IdentityToken}, nil
			}
			if auth.Auth != "" {
				decoded, err := base64.StdEncoding.DecodeString(auth.Auth)
				if err != nil {
					return credential, fmt.Errorf("invalid registry credential encoding")
				}
				user, secret, ok := strings.Cut(string(decoded), ":")
				clear(decoded)
				if !ok {
					return credential, fmt.Errorf("invalid registry credential format")
				}
				return [2]string{user, secret}, nil
			}
			pos := strings.LastIndexByte(name, '/')
			if pos < 0 {
				break
			}
			name = name[:pos]
		}
	}
	return credential, nil
}

// Skopeo inspect does not apply the containers/image signature policy. Refuse
// rules that need verification before using the selective blob downloader.
func requireSelectivePullPolicy(ref reference.Named) error {
	type requirement struct {
		Type string `json:"type"`
	}
	var policy struct {
		Default    []requirement                       `json:"default"`
		Transports map[string]map[string][]requirement `json:"transports"`
	}
	policyFile := "/etc/containers/policy.json"
	if config, err := os.UserConfigDir(); err == nil {
		candidate := filepath.Join(config, "containers", "policy.json")
		if _, err := os.Stat(candidate); err == nil {
			policyFile = candidate
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	data, err := os.ReadFile(policyFile)
	if err != nil {
		return fmt.Errorf("read source image policy: %w", err)
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return fmt.Errorf("read source image policy: %w", err)
	}
	requirements := policy.Default
	rules := policy.Transports["docker"]
	for scope := ref.String(); ; {
		if rule, ok := rules[scope]; ok {
			requirements = rule
			break
		}
		if scope == "" {
			break
		}
		switch {
		case scope == ref.String() && scope != ref.Name():
			scope = ref.Name()
		default:
			if pos := strings.LastIndexByte(scope, '/'); pos >= 0 {
				scope = scope[:pos]
			} else {
				scope = ""
			}
		}
	}
	if len(requirements) != 1 || requirements[0].Type != "insecureAcceptAnything" {
		return fmt.Errorf("selective layer preparation cannot satisfy the source signature policy for this image")
	}
	return nil
}
