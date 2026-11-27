// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
)

const (
	bootDir   = "/usr/share/conceal"
	initramfs = "/scratch/guest-with-config.initramfs"
	scratch   = "/scratch/preparation.raw"
	qgs       = "/run/tdx-qgs/qgs.socket"
	lockPath  = "/run/concealer-worker.lock"
	qemu      = "/usr/bin/qemu-system-x86_64"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "concealer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	isProbe := slices.Equal(args, []string{"probe"})
	if len(args) != 0 && !isProbe {
		return fmt.Errorf("usage: concealer [probe]")
	}
	syscall.Umask(0077)
	data, err := os.ReadFile("/etc/conceal/settings.json")
	if err != nil {
		return err
	}
	var config settings
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("invalid settings JSON")
	}
	if isProbe {
		return config.probe()
	}
	return config.launch()
}

func scratchBytes(value string) (int64, error) {
	if len(value) >= 2 && value[0] >= '1' && value[0] <= '9' {
		suffix := value[len(value)-1]
		bits := 20
		if suffix == 'G' {
			bits = 30
		}
		if suffix == 'M' || suffix == 'G' {
			size, err := strconv.ParseUint(value[:len(value)-1], 10, 63-bits)
			if err == nil {
				return int64(size << bits), nil
			}
		}
	}
	return 0, fmt.Errorf("vm.scratchSize must be a positive size in M or G that fits in int64 bytes")
}

func (s settings) launch() error {
	lock, err := acquireWorkerLock(lockPath)
	if err != nil {
		return err
	}
	defer lock.Close()

	ca, err := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		return err
	}
	files, err := s.guestFiles(string(ca))
	if err != nil {
		return err
	}
	if err := openDevice("/dev/kvm"); err != nil {
		return err
	}
	firmware := "OVMF.inteltdx.fd"
	if s.SNP != nil {
		if s.SNP.Cbitpos < 32 || s.SNP.Cbitpos > 63 || s.SNP.ReducedPhysBits < 0 || s.SNP.ReducedPhysBits > 63 {
			return fmt.Errorf("invalid AMD SEV-SNP address configuration")
		}
		if err := openDevice("/dev/sev"); err != nil {
			return err
		}
		firmware = "OVMF.amdsev.fd"
	} else if info, err := os.Stat(qgs); err != nil || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("Intel QGS socket is unavailable at %s", qgs)
	}
	for _, artifact := range []struct{ name, expected string }{
		{"vmlinuz", s.Boot.KernelSHA256},
		{"guest.cpio.gz", s.Boot.InitramfsSHA256},
		{firmware, s.Boot.FirmwareSHA256},
	} {
		path := filepath.Join(bootDir, artifact.name)
		if err := verifyBootArtifact(path, artifact.expected); err != nil {
			return err
		}
		fmt.Printf("Concealer %s SHA256: %s\n", artifact.name, artifact.expected)
	}
	if err := buildInitramfs(initramfs, filepath.Join(bootDir, "guest.cpio.gz"), files); err != nil {
		return err
	}
	digest, err := bootDigest(initramfs)
	if err != nil {
		return err
	}
	fmt.Printf("Concealer %s SHA256: %s\n", filepath.Base(initramfs), digest)
	size, err := scratchBytes(s.VM.ScratchSize)
	if err != nil {
		return err
	}
	if err := writeFile(scratch, func(file *os.File) error { return file.Truncate(size) }); err != nil {
		return err
	}
	fd := lock.Fd()
	if fd < 3 {
		return fmt.Errorf("unexpected worker lock descriptor %d", fd)
	}
	// QEMU duplicates this descriptor into its fdset during startup. Holding
	// the same open file description keeps the flock until QEMU exits.
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, 0); errno != 0 {
		return fmt.Errorf("pass worker lock to QEMU: %w", errno)
	}
	args := append(s.qemuArgs(), "-add-fd", fmt.Sprintf("fd=%d,set=1,opaque=concealer-worker-lock", fd))
	return syscall.Exec(qemu, args, []string{"TMPDIR=/scratch"})
}

func acquireWorkerLock(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open node worker lock: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("inspect node worker lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("node worker lock must be a regular file")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another Concealer VM holds the node worker lock")
		}
		return nil, fmt.Errorf("acquire node worker lock: %w", err)
	}
	return file, nil
}

func openDevice(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open device %s: %w", path, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("%s must be a character device", path)
	}
	return nil
}

func verifyBootArtifact(path, expected string) error {
	actual, err := bootDigest(path)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("boot artifact SHA256 is missing or differs for %s", filepath.Base(path))
	}
	return nil
}

func bootDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fmt.Errorf("missing or empty boot artifact %s", filepath.Base(path))
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (s settings) qemuArgs() []string {
	vm := s.VM
	tdx := `{"qom-type":"tdx-guest","id":"tdx0","quote-generation-socket":{"type":"unix","path":"/run/tdx-qgs/qgs.socket"}}`
	args := []string{qemu, "-L", "/usr/share/qemu", "-accel", "kvm", "-cpu", "host,pmu=off"}
	if s.SNP != nil {
		args = append(args,
			"-machine", "q35,confidential-guest-support=snp0,memory-backend=ram,kernel-irqchip=split,pic=off,smm=off",
			"-object", fmt.Sprintf("memory-backend-memfd,id=ram,size=%dM", vm.MemoryMiB),
			"-object", fmt.Sprintf("sev-snp-guest,id=snp0,cbitpos=%d,reduced-phys-bits=%d,kernel-hashes=on,policy=0x30000", s.SNP.Cbitpos, s.SNP.ReducedPhysBits),
			"-bios", bootDir+"/OVMF.amdsev.fd",
		)
	} else {
		args = append(args,
			"-machine", "q35,confidential-guest-support=tdx0,kernel-irqchip=split,pic=off,smm=off",
			"-object", tdx, "-bios", bootDir+"/OVMF.inteltdx.fd",
		)
	}
	return append(args,
		"-smp", strconv.Itoa(vm.CPUs), "-m", strconv.Itoa(vm.MemoryMiB),
		"-no-user-config", "-nodefaults", "-no-reboot", "-display", "none", "-serial", "none", "-parallel", "none", "-monitor", "none",
		"-kernel", bootDir+"/vmlinuz", "-initrd", initramfs, "-append", vm.KernelArgs,
		"-drive", "id=scratch,file="+scratch+",format=raw,if=none,aio=threads",
		"-device", "virtio-blk-pci,disable-legacy=on,iommu_platform=on,drive=scratch",
		"-netdev", s.slirp(),
		"-device", "virtio-net-pci,disable-legacy=on,iommu_platform=on,romfile=,netdev=nic")
}
