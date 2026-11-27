// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/fidencio/conceal/internal/workervault"
)

func TestProductionLaunchDisablesGuestConsole(t *testing.T) {
	const kernelArgs = "console=null rdinit=/init systemd.unit=concealer.target net.ifnames=0 panic=1"
	if err := validateKernelArgs(kernelArgs); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"console=ttyS0", "earlycon", "systemd.debug_shell", "rd.break", "init=/bin/sh"} {
		if err := validateKernelArgs(kernelArgs + " " + extra); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}

	var config settings
	if err := json.Unmarshal([]byte(`{"vm":{"hostPort":35802,"port":35802},"network":{"address":"10.0.2.15","subnet":"10.0.2.0/24","gateway":"10.0.2.2","dns":"10.0.2.3","ipv6":{"subnet":"fd00::/64","gateway":"fd00::2","address":"fd00::15","dns":"fd00::3"}}}`), &config); err != nil {
		t.Fatal(err)
	}
	args := config.qemuArgs()
	for _, option := range []string{"-serial", "-parallel", "-monitor", "-display"} {
		index := slices.Index(args, option)
		if index < 0 || args[index+1] != "none" {
			t.Errorf("%s is not disabled", option)
		}
	}
	for _, option := range []string{"-qmp", "-gdb", "-s"} {
		if slices.Contains(args, option) {
			t.Errorf("enabled unexpected option %s", option)
		}
	}
	for _, option := range []string{"net=10.0.2.0/24", "hostfwd=tcp:127.0.0.1:35802-10.0.2.15:35802", "ipv6-net=fd00::/64"} {
		if !strings.Contains(config.slirp(), option) {
			t.Errorf("missing network option %s", option)
		}
	}
}

func TestSNPLaunchUsesMeasuredDirectBoot(t *testing.T) {
	var config settings
	if err := json.Unmarshal([]byte(`{"snp":{"cbitpos":51,"reducedPhysBits":1},"vm":{"memoryMiB":2048}}`), &config); err != nil {
		t.Fatal(err)
	}
	args := config.qemuArgs()
	for _, want := range []string{
		bootDir + "/OVMF.amdsev.fd",
		"q35,confidential-guest-support=snp0,memory-backend=ram,kernel-irqchip=split,pic=off,smm=off",
		"memory-backend-memfd,id=ram,size=2048M",
		"sev-snp-guest,id=snp0,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on,policy=0x30000",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("missing QEMU argument %q", want)
		}
	}
	if cmdline := strings.Join(args, " "); strings.Contains(cmdline, "tdx-guest") || strings.Contains(cmdline, qgs) {
		t.Fatal("SNP QEMU arguments include TDX configuration")
	}
}

func TestWorkerLockSurvivesDescriptorHandoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.lock")
	if err := os.WriteFile(path, nil, 0444); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireWorkerLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	inherited, err := syscall.Dup(int(lock.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	qemuLock := os.NewFile(uintptr(inherited), "worker-lock")
	defer qemuLock.Close()
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	if second, err := acquireWorkerLock(path); err == nil {
		second.Close()
		t.Fatal("replacement acquired the lock while QEMU's descriptor was open")
	}
	if err := qemuLock.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := acquireWorkerLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
}

func TestConfigArchiveDoesNotDependOnInputOrder(t *testing.T) {
	files := []archiveFile{{path: "etc/file", data: "config\n"}, {path: "etc", dir: true}}
	var first, second bytes.Buffer
	if err := writeArchive(&first, files); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(files)
	if err := writeArchive(&second, files); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("archives differ")
	}
	// A newc record has a 110-byte header followed by its NUL-terminated name.
	if !bytes.HasPrefix(first.Bytes(), []byte("07070100000001000041ed")) ||
		string(first.Bytes()[110:114]) != "etc\x00" || first.Len()%4 != 0 {
		t.Fatal("invalid directory header or archive alignment")
	}
}

func TestWorkerGrantChangesBootArchive(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	var cfg settings
	if err := json.Unmarshal([]byte(`{
		"vm":{"cpus":2,"memoryMiB":2048,"hostPort":35802,"port":35802,"scratchSize":"1G",
			"kernelArgs":"console=null rdinit=/init systemd.unit=concealer.target"},
		"network":{"address":"10.0.2.15","subnet":"10.0.2.0/24","gateway":"10.0.2.2","dns":"10.0.2.3"},
		"trustee":{"url":"https://10.0.2.2:35803","keyRepository":"domain"},
		"vault":{"url":"https://10.0.2.2:8200","tokenURI":"kbs:///domain/worker-identity/token",
			"recoveryKeyURI":"kbs:///domain/worker-identity/recovery","transitSignPath":"transit/sign/concealer","pkiSignPath":"pki/sign/concealer"},
		"registry":{"authority":"registry.example","policy":{"default":[{"type":"reject"}]}},
		"startup":{"scratchTimeoutSeconds":900},
		"worker":{"maxConcurrentPreparations":1,"maxConcurrentResolutions":8,"maxLayerBytes":268435456,"authorization":{"grants":[{
			"clientSPKISHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"repository":"registry.example/image",
			"digests":["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
		}]}}
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Trustee.CAPEM = certificate
	cfg.TLS.CAPEM, cfg.Vault.CAPEM = certificate, certificate
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Vault.SigningPublicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	cfg.Worker.Authorization.ClientCAPEM = certificate

	boot := func(t *testing.T) []byte {
		t.Helper()
		files, err := cfg.guestFiles(certificate)
		if err != nil {
			t.Fatal(err)
		}
		var archive bytes.Buffer
		if err := writeArchive(&archive, files); err != nil {
			t.Fatal(err)
		}
		return archive.Bytes()
	}
	original := boot(t)
	cfg.VM.HostPort++
	if !bytes.Equal(original, boot(t)) {
		t.Fatal("a host-only port change altered the guest archive")
	}
	cfg.Worker.Authorization.Grants[0].Digests[0] = "sha256:" + strings.Repeat("a", 64)
	if bytes.Equal(original, boot(t)) {
		t.Fatal("a grant change did not alter the guest archive")
	}
	t.Run("Trustee authority is measured without Vault settings", func(t *testing.T) {
		native := cfg
		raw := []byte(`{"trusteeAuthority":{"recoveryKeyURI":"kbs:///domain/worker-identity/recovery"}}`)
		if err := json.Unmarshal(raw, &native); err != nil {
			t.Fatal(err)
		}
		native.TrusteeAuthority.SigningPublicKeyPEM = cfg.Vault.SigningPublicPEM
		if _, err := native.guestFiles(certificate); err == nil {
			t.Fatal("accepted two worker authorities")
		}
		native.Vault = workervault.Config{}
		files, err := native.guestFiles(certificate)
		if err != nil {
			t.Fatal(err)
		}
		var haveConfig, haveTrustee bool
		for _, file := range files {
			switch file.path {
			case "etc/concealer/config.json":
				haveConfig = strings.Contains(file.data, `"worker_trustee":"/etc/concealer/worker-trustee.json"`)
			case "etc/concealer/worker-trustee.json":
				haveTrustee = strings.Contains(file.data, `"repository":"domain"`) &&
					strings.Contains(file.data, `"recoveryKeyURI":"kbs:///domain/worker-identity/recovery"`)
			case "etc/concealer/worker-vault.json":
				t.Fatal("included Vault settings in the Trustee profile")
			}
		}
		if !haveConfig || !haveTrustee {
			t.Fatal("incomplete measured Trustee settings")
		}
		native.TrusteeAuthority.RecoveryKeyURI = "kbs:///other/worker-identity/recovery"
		if _, err := native.guestFiles(certificate); err == nil {
			t.Fatal("accepted a recovery key from another domain")
		}
	})
	cfg.Worker.Authorization.Grants = nil
	if _, err := cfg.guestFiles(certificate); err == nil {
		t.Fatal("a guest without grants passed preflight")
	}
}

func TestBootArtifactHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot")
	approved := []byte("approved guest artifact")
	if err := os.WriteFile(path, approved, 0600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(approved))
	if err := verifyBootArtifact(path, digest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replaced guest artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyBootArtifact(path, digest); err == nil {
		t.Fatal("accepted a boot artifact with a different digest")
	}
}
