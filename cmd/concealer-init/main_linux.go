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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	configPath = "/etc/concealer/config.json"
	scratch    = "/var/lib/concealer"
	mapping    = "concealer-scratch"
	worker     = "/usr/bin/confidential-snapshotter"
	aaSocket   = "/run/confidential-containers/attestation-agent/attestation-agent.sock"
)

type config struct {
	Interface     string `json:"interface"`
	Address       string `json:"address"`
	Gateway       string `json:"gateway"`
	ScratchDevice string `json:"scratch_device"`
	Listen        string `json:"listen"`
	Registry      string `json:"registry"`
	TLSCert       string `json:"tls_cert"`
	TLSKey        string `json:"tls_key"`
	SigningKey    string `json:"signing_key"`
	Seal          string `json:"seal"`
	FixtureKeys   string `json:"fixture_keys"`
	KeyRepository string `json:"key_repository"`
	CDHConfig     string `json:"cdh_config"`
	RegistryAuth  string `json:"registry_auth_resource"`
	AACommand     string `json:"aa_command"`
	CDHCommand    string `json:"cdh_command"`
	AAConfig      string `json:"aa_config"`

	WorkerAuthorization string `json:"worker_authorization"`
	WorkerTrustee       string `json:"worker_trustee"`
	WorkerVault         string `json:"worker_vault"`
	RegistryNetwork     string `json:"registry_network"`

	IPv6Address string `json:"ipv6_address"`
	IPv6Gateway string `json:"ipv6_gateway"`

	MaxConcurrentPreparations int   `json:"max_concurrent_preparations"`
	MaxConcurrentResolutions  int   `json:"max_concurrent_resolutions"`
	MaxLayerBytes             int64 `json:"max_layer_bytes"`
}

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	if filepath.Base(os.Args[0]) == "seal-with-key" {
		err = sealWithKey(ctx, os.Args[1:], os.Stdin)
	} else {
		err = run(ctx, os.Args[1:])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func readConfig(path string) (config, error) {
	cfg := config{MaxConcurrentPreparations: 3, MaxConcurrentResolutions: 8, MaxLayerBytes: 220 << 30}
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("unexpected content after preparation config")
	}
	if cfg.MaxConcurrentPreparations < 1 {
		return cfg, errors.New("max_concurrent_preparations must be positive")
	}
	prefix, err := netip.ParsePrefix(cfg.Address)
	if err != nil {
		return cfg, fmt.Errorf("invalid guest address: %w", err)
	}
	gateway, err := netip.ParseAddr(cfg.Gateway)
	if err != nil || !prefix.Contains(gateway) || gateway == prefix.Addr() {
		return cfg, errors.New("gateway must be a separate address on the guest subnet")
	}
	if cfg.IPv6Address != "" || cfg.IPv6Gateway != "" {
		prefix6, prefixErr := netip.ParsePrefix(cfg.IPv6Address)
		gateway6, gatewayErr := netip.ParseAddr(cfg.IPv6Gateway)
		if !prefix.Addr().Is4() || prefixErr != nil || gatewayErr != nil ||
			!prefix6.Addr().Is6() || prefix6.Addr().Is4In6() || gateway6.Is4In6() ||
			!prefix6.Contains(gateway6) || gateway6 == prefix6.Addr() {
			return cfg, errors.New("IPv6 requires an IPv4 configuration and separate guest and gateway IPv6 addresses in the same prefix")
		}
	}
	if _, err := netip.ParseAddrPort(cfg.Listen); err != nil {
		return cfg, fmt.Errorf("invalid listen address: %w", err)
	}
	if cfg.Interface == "" || cfg.Registry == "" || filepath.Dir(cfg.ScratchDevice) != "/dev" ||
		!filepath.IsAbs(cfg.Seal) {
		return cfg, errors.New("preparation config requires an interface, registry, scratch device, and absolute provisioning paths")
	}
	if cfg.KeyRepository == "" {
		if cfg.WorkerVault != "" || cfg.WorkerTrustee != "" || !filepath.IsAbs(cfg.TLSCert) || !filepath.IsAbs(cfg.TLSKey) || !filepath.IsAbs(cfg.SigningKey) {
			return cfg, errors.New("fixture worker requires guest-local TLS and signing files")
		}
	} else if (cfg.WorkerVault == "") == (cfg.WorkerTrustee == "") ||
		(cfg.WorkerVault != "" && !filepath.IsAbs(cfg.WorkerVault)) ||
		(cfg.WorkerTrustee != "" && (!filepath.IsAbs(cfg.WorkerTrustee) || !filepath.IsAbs(cfg.AAConfig))) ||
		cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.SigningKey != "" {
		return cfg, errors.New("Trustee worker requires one measured authority without local TLS or signing keys")
	}
	if cfg.KeyRepository == "" {
		if cfg.CDHConfig != "" || cfg.AAConfig != "" || cfg.AACommand != "" || cfg.CDHCommand != "" || cfg.RegistryAuth != "" || !filepath.IsAbs(cfg.FixtureKeys) {
			return cfg, errors.New("fixture keys require a guest-local directory")
		}
	} else if cfg.FixtureKeys != "" || !filepath.IsAbs(cfg.CDHConfig) || (cfg.AAConfig != "" && !filepath.IsAbs(cfg.AAConfig)) {
		return cfg, errors.New("Trustee keys require a CDH config and no fixture key directory")
	}
	for _, bin := range []string{cfg.AACommand, cfg.CDHCommand} {
		if bin != "" && !filepath.IsAbs(bin) {
			return cfg, errors.New("provider executable paths must be absolute")
		}
	}
	return cfg, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) == 4 && (args[0] == "open" || args[0] == "close") {
		return scratchAction(ctx, args[0], args[1], args[2], args[3])
	}
	if len(args) != 1 {
		return errors.New("usage: concealer-init network|attest|wait-attest|worker|open-scratch|close-scratch")
	}
	cfg, err := readConfig(configPath)
	if err != nil {
		return fmt.Errorf("load preparation config: %w", err)
	}

	switch args[0] {
	case "network":
		if err := waitFor(ctx, filepath.Join("/sys/class/net", cfg.Interface), 0); err != nil {
			return err
		}
		return configureNetwork(ctx, cfg)
	case "open-scratch":
		if err := waitFor(ctx, cfg.ScratchDevice, os.ModeDevice); err != nil {
			return err
		}
		return scratchAction(ctx, "open", cfg.ScratchDevice, mapping, scratch)
	case "close-scratch":
		return scratchAction(ctx, "close", cfg.ScratchDevice, mapping, scratch)
	case "attest":
		if cfg.KeyRepository == "" {
			return nil
		}
		bin := cfg.AACommand
		if bin == "" {
			bin = "/usr/bin/ttrpc-aa"
		}
		args := []string{"--attestation_sock", "unix://" + aaSocket}
		if cfg.AAConfig != "" {
			args = append(args, "--config-file", cfg.AAConfig)
		}
		return execProgram(bin, args, os.Environ())
	case "wait-attest":
		if cfg.KeyRepository == "" {
			return nil
		}
		return waitFor(ctx, aaSocket, os.ModeSocket)
	case "worker":
		if err := command(ctx, "mountpoint", "-q", scratch); err != nil {
			return errors.New("protected scratch is unavailable")
		}
		return startWorker(cfg)
	default:
		return fmt.Errorf("unknown preparation operation %q", args[0])
	}
}

func waitFor(ctx context.Context, path string, mode os.FileMode) error {
	ctx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if info, err := os.Stat(path); err == nil && (mode == 0 || info.Mode()&os.ModeType == mode) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for %s: %w", path, ctx.Err())
		case <-tick.C:
		}
	}
}

func configureNetwork(ctx context.Context, cfg config) error {
	if cfg.IPv6Address != "" {
		// IPv6 is statically configured. Suppress SLAAC addresses and RA routes.
		acceptRA := filepath.Join("/proc/sys/net/ipv6/conf", cfg.Interface, "accept_ra")
		if err := os.WriteFile(acceptRA, []byte("0\n"), 0644); err != nil {
			return fmt.Errorf("disable guest IPv6 router advertisements: %w", err)
		}
	}
	commands := [][]string{
		{"link", "set", "dev", "lo", "up"},
		{"link", "set", "dev", cfg.Interface, "up"},
		{"address", "replace", cfg.Address, "dev", cfg.Interface},
		{"route", "replace", "default", "via", cfg.Gateway, "dev", cfg.Interface},
	}
	if cfg.IPv6Address != "" {
		commands = append(commands, []string{"-6", "address", "replace", cfg.IPv6Address, "dev", cfg.Interface, "nodad"},
			[]string{"-6", "route", "replace", "default", "via", cfg.IPv6Gateway, "dev", cfg.Interface})
	}
	for _, args := range commands {
		if err := command(ctx, "ip", args...); err != nil {
			return err
		}
	}
	return nil
}

func command(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func execProgram(bin string, args, env []string) error {
	return syscall.Exec(bin, append([]string{bin}, args...), env)
}

func startWorker(cfg config) error {
	swaps, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return fmt.Errorf("check guest swap: %w", err)
	}
	if _, devices, ok := bytes.Cut(swaps, []byte("\n")); !ok || len(bytes.TrimSpace(devices)) != 0 {
		return errors.New("Concealer worker requires guest swap to be disabled")
	}
	args := []string{"-worker-listen", cfg.Listen, "-worker-cert", cfg.TLSCert,
		"-worker-key", cfg.TLSKey, "-worker-registry", cfg.Registry, "-worker-seal", cfg.Seal,
		"-worker-signing-key", cfg.SigningKey, "-root", scratch,
		"-worker-max-concurrent-preparations", strconv.Itoa(cfg.MaxConcurrentPreparations)}
	if cfg.WorkerAuthorization != "" {
		if !filepath.IsAbs(cfg.WorkerAuthorization) {
			return errors.New("worker authorization policy path must be absolute")
		}
		args = append(args, "-worker-authorization", cfg.WorkerAuthorization)
	}
	if cfg.KeyRepository != "" {
		if cfg.RegistryNetwork != "" && !filepath.IsAbs(cfg.RegistryNetwork) {
			return errors.New("registry network policy path must be absolute")
		}
		args = append(args, "-worker-vault", cfg.WorkerVault, "-worker-trustee", cfg.WorkerTrustee, "-worker-registry-network", cfg.RegistryNetwork,
			"-worker-max-concurrent-resolutions", strconv.Itoa(cfg.MaxConcurrentResolutions),
			"-worker-max-layer-bytes", strconv.FormatInt(cfg.MaxLayerBytes, 10))
	}
	env := os.Environ()
	if cfg.KeyRepository == "" {
		if err := os.MkdirAll(cfg.FixtureKeys, 0700); err != nil {
			return err
		}
		for i, entry := range env {
			if strings.HasPrefix(entry, "CONFIDENTIAL_LOCAL_KEYS=") {
				env = append(env[:i], env[i+1:]...)
				break
			}
		}
		env = append(env, "CONFIDENTIAL_LOCAL_KEYS="+cfg.FixtureKeys)
	} else {
		args = append(args, "-worker-key-repository", cfg.KeyRepository, "-worker-cdh-config", cfg.CDHConfig,
			"-worker-registry-auth-resource", cfg.RegistryAuth)
		if cfg.CDHCommand != "" {
			args = append(args, "-worker-cdh-command", cfg.CDHCommand)
		}
	}
	return execProgram(worker, args, env)
}
