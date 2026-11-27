// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var mapperName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,100}$`)

type scratchDisk struct {
	device string
	name   string
	target string
}

func scratchAction(ctx context.Context, action, device, name, target string) error {
	if filepath.Dir(device) != "/dev" || !mapperName.MatchString(name) || !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" {
		return errors.New("invalid scratch device, mapping name, or mount directory")
	}
	disk := scratchDisk{device: device, name: name, target: target}
	if action == "close" {
		return disk.close(ctx)
	}
	if err := disk.open(ctx); err != nil {
		return err
	}
	logScratch(target)
	return nil
}

func logScratch(target string) {
	fmt.Printf("scratch mounted at %s\n", target)
}

func (d scratchDisk) metadata() string  { return "/run/" + d.name + "-metadata" }
func (d scratchDisk) integrity() string { return d.name + "-integrity" }
func (d scratchDisk) encrypted() string { return d.name + "-crypt" }
func (d scratchDisk) zero() string      { return d.name + "-zero" }

func dm(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "dmsetup", append([]string{"--noudevsync", "--noudevrules"}, args...)...)
}

func dmCommand(ctx context.Context, args ...string) error {
	cmd := dm(ctx, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("dmsetup %s: %w", args[0], err)
	}
	return nil
}

func dmTable(ctx context.Context, name string, table []byte, options ...string) error {
	cmd := dm(ctx, append([]string{"create", name}, options...)...)
	cmd.Stdin = bytes.NewReader(table)
	// Do not log tool output when passing a key-bearing table.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("create device-mapper table for %s: %w", name, err)
	}
	return nil
}

func dmDevice(ctx context.Context, name string) (string, error) {
	raw, err := dm(ctx, "info", "--columns", "--noheadings", "--separator", ":", "-o", "major,minor", name).Output()
	if err != nil {
		return "", fmt.Errorf("read device number for %s: %w", name, err)
	}
	return strings.Join(strings.Fields(string(raw)), ""), nil
}

func (d scratchDisk) open(ctx context.Context) (result error) {
	info, err := os.Lstat(d.device)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeType != os.ModeDevice {
		return errors.New("scratch must be a dedicated block device")
	}
	raw, err := exec.CommandContext(ctx, "blockdev", "--getsz", d.device).Output()
	if err != nil {
		return fmt.Errorf("read scratch disk size: %w", err)
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || sectors < 65536 || sectors > math.MaxInt64/512 {
		return errors.New("scratch device size is outside the supported range")
	}
	// A snapshot exception covers 64 KiB. Keep every chunk in bounds on
	// both the zero origin and the encrypted copy-on-write device.
	const chunkSectors = 128
	sectors -= sectors % chunkSectors
	metadataBytes := ((sectors/8*48+4095)/4096)*4096 + 8*1024*1024
	available, err := availableMemoryKiB()
	if err != nil {
		return err
	}
	if metadataBytes/1024 >= available {
		return fmt.Errorf("protected scratch metadata needs %d KiB of guest memory; %d KiB available", metadataBytes/1024, available)
	}

	metadata := d.metadata()
	if err := os.Mkdir(metadata, 0700); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			result = errors.Join(result, d.close(cleanup))
		}
	}()
	options := fmt.Sprintf("mode=0700,noswap,size=%d", metadataBytes+4096)
	if err := command(ctx, "mount", "-t", "tmpfs", "-o", options, "tmpfs", metadata); err != nil {
		return err
	}
	tags := filepath.Join(metadata, "tags")
	f, err := os.OpenFile(tags, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Truncate(int64(metadataBytes)), f.Close()); err != nil {
		return err
	}
	raw, err = exec.CommandContext(ctx, "losetup", "--find", "--show", tags).Output()
	if err != nil {
		return fmt.Errorf("attach scratch metadata loop device: %w", err)
	}
	loop := strings.TrimSpace(string(raw))
	if err := os.WriteFile(filepath.Join(metadata, "loop"), []byte(loop), 0600); err != nil {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		return errors.Join(err, command(cleanup, "losetup", "-d", loop))
	}
	integrity := fmt.Appendf(nil, "0 %d integrity %s 0 32 D 5 fix_padding journal_sectors:0 buffer_sectors:128 meta_device:%s block_size:4096\n", sectors, d.device, loop)
	if err := dmTable(ctx, d.integrity(), integrity); err != nil {
		return err
	}
	integrityDevice, err := dmDevice(ctx, d.integrity())
	if err != nil {
		return err
	}
	if err := createEncryptedScratch(ctx, d.encrypted(), sectors, integrityDevice); err != nil {
		return err
	}
	if err := dmTable(ctx, d.zero(), fmt.Appendf(nil, "0 %d zero\n", sectors), "--readonly"); err != nil {
		return err
	}
	zeroDevice, err := dmDevice(ctx, d.zero())
	if err != nil {
		return err
	}
	encryptedDevice, err := dmDevice(ctx, d.encrypted())
	if err != nil {
		return err
	}
	// The transient exception map stays in guest memory. Untouched chunks
	// read from the zero origin, and the COW device authenticates all writes.
	snapshot := fmt.Appendf(nil, "0 %d snapshot %s %s N %d\n", sectors, zeroDevice, encryptedDevice, chunkSectors)
	if err := dmTable(ctx, d.name, snapshot); err != nil {
		return err
	}
	if err := dmCommand(ctx, "mknodes", d.name); err != nil {
		return err
	}
	data := filepath.Join("/dev/mapper", d.name)
	if err := command(ctx, "mkfs.ext4", "-q", "-E", "nodiscard,lazy_itable_init=1,lazy_journal_init=1", data); err != nil {
		return err
	}
	if err := os.MkdirAll(d.target, 0700); err != nil {
		return err
	}
	if err := command(ctx, "mount", "-t", "ext4", "-o", "nodev,nosuid,noexec,noatime,noinit_itable", data, d.target); err != nil {
		return err
	}
	return os.Chmod(d.target, 0700)
}

func createEncryptedScratch(ctx context.Context, name string, sectors uint64, integrityDevice string) error {
	var key [96]byte
	defer clear(key[:])
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	table := make([]byte, 0, 512)
	table = fmt.Appendf(table, "0 %d crypt capi:authenc(hmac(sha256),xts(aes))-random ", sectors)
	table = hex.AppendEncode(table, key[:])
	table = fmt.Appendf(table, " 0 %s 0 2 integrity:32:aead sector_size:4096\n", integrityDevice)
	defer clear(table)
	return dmTable(ctx, name, table)
}

func (d scratchDisk) close(ctx context.Context) error {
	if exec.CommandContext(ctx, "mountpoint", "-q", d.target).Run() == nil {
		if err := command(ctx, "umount", d.target); err != nil {
			return err
		}
	}
	for _, name := range []string{d.name, d.zero(), d.encrypted(), d.integrity()} {
		if dm(ctx, "info", name).Run() == nil {
			if err := dmCommand(ctx, "remove", name); err != nil {
				return err
			}
		}
	}
	metadata := d.metadata()
	loopFile := filepath.Join(metadata, "loop")
	loop, err := os.ReadFile(loopFile)
	if err == nil {
		if err := command(ctx, "losetup", "-d", strings.TrimSpace(string(loop))); err != nil {
			return err
		}
		if err := os.Remove(loopFile); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exec.CommandContext(ctx, "mountpoint", "-q", metadata).Run() == nil {
		if err := command(ctx, "umount", metadata); err != nil {
			return err
		}
	}
	if err := os.Remove(metadata); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return ctx.Err()
}

func availableMemoryKiB() (uint64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) >= 2 && bytes.Equal(fields[0], []byte("MemAvailable:")) {
			return strconv.ParseUint(string(fields[1]), 10, 64)
		}
	}
	return 0, errors.New("MemAvailable is missing from /proc/meminfo")
}
