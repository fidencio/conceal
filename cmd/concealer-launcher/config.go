// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fidencio/conceal/internal/registryaccess"
	"github.com/fidencio/conceal/internal/workeraccess"
	"github.com/fidencio/conceal/internal/workertrustee"
	"github.com/fidencio/conceal/internal/workervault"
)

type networkFamily struct {
	Subnet  string
	Gateway string
	Address string
	DNS     string
}

type settings struct {
	Boot struct {
		KernelSHA256    string
		InitramfsSHA256 string
		FirmwareSHA256  string
	}
	SNP *struct {
		Cbitpos         int
		ReducedPhysBits int
	}
	VM struct {
		CPUs        int
		MemoryMiB   int
		ScratchSize string
		Port        int
		HostPort    int
		KernelArgs  string
	}
	Network struct {
		networkFamily
		IPv6 networkFamily
	}
	TLS struct {
		CAPEM string
	}
	Trustee struct {
		URL             string
		CAPEM           string
		KeyRepository   string
		RegistryAuthURI string
	}
	Vault            workervault.Config
	TrusteeAuthority *struct {
		ExternalPlugin      string
		RecoveryKeyURI      string
		SigningPublicKeyPEM string
	}
	Registry struct {
		Authority string
		CAPEM     string
		Policy    map[string]any
		Network   registryaccess.Policy
	}
	Proxy struct {
		HTTPProxy  string
		HTTPSProxy string
		NoProxy    []string
	}
	Startup struct {
		ScratchTimeoutSeconds int
	}
	Worker struct {
		MaxConcurrentPreparations int
		MaxConcurrentResolutions  int
		MaxLayerBytes             int64
		Authorization             workeraccess.Policy
	}
}

type archiveFile struct {
	path string
	data string
	dir  bool
}

var (
	keyURI           = regexp.MustCompile(`^kbs:///[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	repository       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	authorityPattern = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$`)
	bypassPattern    = regexp.MustCompile(`^[A-Za-z0-9_.:*\[\]/-]+$`)
)

func validateAuthority(authority string) bool {
	if !authorityPattern.MatchString(authority) {
		return false
	}
	endpoint, err := url.Parse("https://" + authority)
	if err != nil || endpoint.Hostname() == "" {
		return false
	}
	if strings.HasPrefix(authority, "[") {
		ip, err := netip.ParseAddr(endpoint.Hostname())
		if err != nil || !ip.Is6() {
			return false
		}
	}
	if endpoint.Port() == "" {
		return true
	}
	port, err := strconv.ParseUint(endpoint.Port(), 10, 16)
	return err == nil && port != 0
}

func validOrigin(raw string, schemes ...string) bool {
	u, err := url.Parse(raw)
	return err == nil && slices.Contains(schemes, u.Scheme) &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		(u.Path == "" || u.Path == "/") && validateAuthority(u.Host)
}

func (n networkFamily) validate(ipv6 bool) (int, error) {
	prefix, err := netip.ParsePrefix(n.Subnet)
	if err != nil || prefix != prefix.Masked() || prefix.Addr().Is6() != ipv6 {
		return 0, fmt.Errorf("invalid guest subnet")
	}
	used := map[netip.Addr]bool{prefix.Addr(): true}
	if !ipv6 {
		broadcast := prefix.Addr().As4()
		for bit := prefix.Bits(); bit < 32; bit++ {
			broadcast[bit/8] |= 1 << (7 - bit%8)
		}
		used[netip.AddrFrom4(broadcast)] = true
	}
	for _, raw := range []string{n.Gateway, n.Address, n.DNS} {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !prefix.Contains(addr) || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || used[addr] {
			return 0, fmt.Errorf("guest, gateway and DNS must be distinct unicast addresses in the configured subnet")
		}
		used[addr] = true
	}
	return prefix.Bits(), nil
}

func (s settings) slirp() string {
	n, vm := s.Network, s.VM
	options := []string{"user", "id=nic", "net=" + n.Subnet, "host=" + n.Gateway, "dns=" + n.DNS,
		fmt.Sprintf("hostfwd=tcp:127.0.0.1:%d-%s:%d", vm.HostPort, n.Address, vm.Port)}
	if n.IPv6 != (networkFamily{}) {
		options = append(options, "ipv4=on", "ipv6=on", "ipv6-net="+n.IPv6.Subnet,
			"ipv6-host="+n.IPv6.Gateway, "ipv6-dns="+n.IPv6.DNS)
	} else {
		options = append(options, "ipv6=off")
	}
	return strings.Join(options, ",")
}

func (s settings) guestFiles(systemCA string) ([]archiveFile, error) {
	vm, n, trustee, registry := s.VM, s.Network, s.Trustee, s.Registry
	if vm.CPUs < 1 || vm.MemoryMiB < 1 || vm.Port < 1 || vm.Port > 65535 || vm.HostPort < 1 || vm.HostPort > 65535 {
		return nil, fmt.Errorf("invalid VM CPU, memory or port settings")
	}
	scratchSize, err := scratchBytes(vm.ScratchSize)
	if err != nil {
		return nil, err
	}
	if s.Worker.MaxConcurrentPreparations < 1 || s.Worker.MaxConcurrentPreparations > 128 ||
		s.Worker.MaxConcurrentResolutions < 1 || s.Worker.MaxConcurrentResolutions > 128 ||
		s.Worker.MaxLayerBytes < 1 || s.Worker.MaxLayerBytes > scratchSize/int64(s.Worker.MaxConcurrentPreparations)/2 {
		return nil, fmt.Errorf("worker requires positive operation limits and scratch for two layer copies per slot")
	}
	if err := validateKernelArgs(vm.KernelArgs); err != nil {
		return nil, err
	}
	bits, err := n.networkFamily.validate(false)
	if err != nil {
		return nil, fmt.Errorf("IPv4: %w", err)
	}
	if !validOrigin(trustee.URL, "https") || !repository.MatchString(trustee.KeyRepository) ||
		(trustee.RegistryAuthURI != "" && !keyURI.MatchString(trustee.RegistryAuthURI)) {
		return nil, fmt.Errorf("invalid Trustee endpoint, repository, or resource URI")
	}
	authorityField, authorityPath := "worker_vault", "etc/concealer/worker-vault.json"
	var authorityConfig any = s.Vault
	authorityCA, signingPEM := s.Vault.CAPEM, s.Vault.SigningPublicPEM
	if s.TrusteeAuthority == nil {
		if _, err := s.Vault.CA(); err != nil {
			return nil, err
		}
	} else {
		if s.Vault != (workervault.Config{}) {
			return nil, fmt.Errorf("configure exactly one worker authority")
		}
		config := workertrustee.Config{
			URL: trustee.URL, CAPEM: trustee.CAPEM, Repository: trustee.KeyRepository,
			ExternalPlugin: s.TrusteeAuthority.ExternalPlugin,
			RecoveryKeyURI: s.TrusteeAuthority.RecoveryKeyURI, SigningPublicPEM: s.TrusteeAuthority.SigningPublicKeyPEM,
		}
		if _, err := config.CA(); err != nil {
			return nil, err
		}
		if config.RecoveryKeyURI == trustee.RegistryAuthURI {
			return nil, fmt.Errorf("registry credentials require a distinct Trustee resource")
		}
		authorityField, authorityPath = "worker_trustee", "etc/concealer/worker-trustee.json"
		authorityConfig = config
		authorityCA, signingPEM = config.CAPEM, config.SigningPublicPEM
	}
	if _, err := certificates(authorityCA); err != nil {
		return nil, fmt.Errorf("worker authority CA: %w", err)
	}
	block, tail := pem.Decode([]byte(signingPEM))
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(tail)) != "" {
		return nil, fmt.Errorf("worker authority signer requires one Ed25519 public PEM key")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if _, ok := public.(ed25519.PublicKey); err != nil || !ok {
		return nil, fmt.Errorf("worker authority signer requires an Ed25519 public key")
	}
	authorityJSON, err := json.Marshal(authorityConfig)
	if err != nil {
		return nil, err
	}
	if !validateAuthority(registry.Authority) || len(registry.Policy) == 0 {
		return nil, fmt.Errorf("registry authority and trust policy are required")
	}
	registryHost := registry.Authority
	if registryHost == "docker.io" {
		registryHost = "registry-1.docker.io"
	}
	if _, err := registryaccess.New(registryHost, registry.Network); err != nil {
		return nil, err
	}
	registryNetworkJSON, err := json.Marshal(registry.Network)
	if err != nil {
		return nil, err
	}
	if _, err := certificates(trustee.CAPEM); err != nil {
		return nil, fmt.Errorf("Trustee CA: %w", err)
	}
	if _, err := s.probeTLS(); err != nil {
		return nil, err
	}
	registryCA := ""
	if registry.CAPEM != "" {
		if _, err := certificates(registry.CAPEM); err != nil {
			return nil, fmt.Errorf("registry CA: %w", err)
		}
		registryCA = strings.TrimSpace(registry.CAPEM) + "\n"
	}
	if s.Startup.ScratchTimeoutSeconds < 1 || s.Worker.MaxConcurrentPreparations < 1 {
		return nil, fmt.Errorf("scratch startup timeout and worker concurrency must be positive")
	}
	if _, err := s.Worker.Authorization.ClientCAs(); err != nil {
		return nil, err
	}
	if _, err := certificates(s.Worker.Authorization.ClientCAPEM); err != nil {
		return nil, fmt.Errorf("worker client CA: %w", err)
	}
	authorizationJSON, err := json.Marshal(s.Worker.Authorization)
	if err != nil {
		return nil, err
	}
	config := map[string]any{
		"worker_authorization":        "/etc/concealer/worker-authorization.json",
		"max_concurrent_preparations": s.Worker.MaxConcurrentPreparations,
		"max_concurrent_resolutions":  s.Worker.MaxConcurrentResolutions,
		"max_layer_bytes":             s.Worker.MaxLayerBytes,
		"registry_network":            "/etc/concealer/registry-network.json",
		"interface":                   "eth0", "address": fmt.Sprintf("%s/%d", n.Address, bits),
		"gateway": n.Gateway, "scratch_device": "/dev/vda",
		"listen": net.JoinHostPort(n.Address, strconv.Itoa(vm.Port)), "registry": registry.Authority,
		authorityField:   "/" + authorityPath,
		"seal":           "/usr/bin/seal-with-key",
		"key_repository": trustee.KeyRepository, "aa_config": "/etc/concealer/aa.toml",
		"cdh_config": "/etc/concealer/cdh.toml", "registry_auth_resource": trustee.RegistryAuthURI,
	}
	resolv := "nameserver " + n.DNS + "\n"
	if n.IPv6 != (networkFamily{}) {
		bits, err := n.IPv6.validate(true)
		if err != nil {
			return nil, fmt.Errorf("IPv6: %w", err)
		}
		config["ipv6_address"] = fmt.Sprintf("%s/%d", n.IPv6.Address, bits)
		config["ipv6_gateway"] = n.IPv6.Gateway
		resolv = "nameserver " + n.IPv6.DNS + "\n" + resolv
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	policyJSON, err := json.Marshal(registry.Policy)
	if err != nil {
		return nil, err
	}
	ca := strings.TrimSpace(trustee.CAPEM)
	scratchTimeout := fmt.Sprintf("TimeoutStartSec=%ds\n", s.Startup.ScratchTimeoutSeconds)
	files := []archiveFile{
		{path: "etc/concealer/config.json", data: string(configJSON)},
		{path: "etc/concealer/worker-authorization.json", data: string(authorizationJSON)},
		{path: "etc/concealer/registry-network.json", data: string(registryNetworkJSON)},
		{path: "etc/concealer/aa.toml", data: fmt.Sprintf("[token_configs.kbs]\nurl = %q\ncert = \"\"\"\n%s\n\"\"\"\n[eventlog_config]\ninit_pcr = 17\n[log]\nlevel = \"warn\"\n", trustee.URL, ca)},
		{path: "etc/concealer/cdh.toml", data: fmt.Sprintf("[kbc]\nname = \"cc_kbc\"\nurl = %q\nkbs_cert = \"\"\"\n%s\n\"\"\"\n", trustee.URL, ca)},
		{path: authorityPath, data: string(authorityJSON)},
		{path: "etc/systemd/coredump.conf.d", dir: true},
		{path: "etc/systemd/coredump.conf.d/90-concealer.conf", data: "[Coredump]\nStorage=none\nProcessSizeMax=0\n"},
		{path: "etc/resolv.conf", data: resolv},
		{path: "etc/ssl/certs/ca-certificates.crt", data: strings.TrimRight(systemCA, "\r\n") + "\n" + registryCA},
		{path: "etc/containers/policy.json", data: string(policyJSON)},
	}
	proxyEnv, err := s.proxyEnvironment()
	if err != nil {
		return nil, err
	}
	if proxyEnv != "" {
		files = append(files, archiveFile{path: "etc/concealer/proxy.env", data: proxyEnv})
	}
	// These settings are inside the measured initramfs. A host that adds a
	// serial device must still get no service output from the approved guest.
	const quiet = "[Service]\nStandardOutput=null\nStandardError=null\n"
	for _, service := range []string{"attest", "network", "scratch", "worker"} {
		directory := "etc/systemd/system/concealer-" + service + ".service.d"
		dropin := quiet
		if service == "scratch" {
			dropin += scratchTimeout
		}
		if proxyEnv != "" && (service == "attest" || service == "worker") {
			dropin += "EnvironmentFile=/etc/concealer/proxy.env\n"
		}
		files = append(files, archiveFile{path: directory, dir: true},
			archiveFile{path: directory + "/20-launcher.conf", data: dropin})
	}
	return files, nil
}

func validateKernelArgs(args string) error {
	fields := strings.Fields(args)
	for _, required := range []string{"console=null", "rdinit=/init", "systemd.unit=concealer.target"} {
		if !slices.Contains(fields, required) {
			return fmt.Errorf("vm.kernelArgs must retain %s", required)
		}
	}
	// Keep console, init, and systemd debug switches out of the measured profile.
	for _, field := range fields {
		switch field {
		case "console=null", "rdinit=/init", "systemd.unit=concealer.target", "net.ifnames=0":
			continue
		}
		if value, ok := strings.CutPrefix(field, "panic="); ok {
			if _, err := strconv.ParseInt(value, 10, 32); err == nil {
				continue
			}
		}
		return fmt.Errorf("unsupported argument in vm.kernelArgs")
	}
	return nil
}

func (s settings) proxyEnvironment() (string, error) {
	proxy := s.Proxy
	var out strings.Builder
	write := func(key, value string) {
		fmt.Fprintf(&out, "%s=%s\n%s=%s\n", key, value, strings.ToLower(key), value)
	}
	for _, pair := range [][2]string{{"HTTP_PROXY", proxy.HTTPProxy}, {"HTTPS_PROXY", proxy.HTTPSProxy}} {
		if pair[1] != "" {
			if !validOrigin(pair[1], "http", "https") {
				return "", fmt.Errorf("%s requires an HTTP(S) origin without credentials", pair[0])
			}
			write(pair[0], pair[1])
		}
	}
	if out.Len() == 0 && len(proxy.NoProxy) == 0 {
		return "", nil
	}
	bypass := []string{"localhost", "127.0.0.1", "::1"}
	for _, entry := range proxy.NoProxy {
		if !bypassPattern.MatchString(entry) {
			return "", fmt.Errorf("invalid NO_PROXY entry")
		}
		if !slices.Contains(bypass, entry) {
			bypass = append(bypass, entry)
		}
	}
	write("NO_PROXY", strings.Join(bypass, ","))
	return out.String(), nil
}
