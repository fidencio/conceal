#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run as root in a disposable Linux VM with the guest kernel prerequisites.
set -euo pipefail
concealer_init=$(realpath "${1:?usage: check-scratch-integrity.sh CONCEALER_INIT}")
work=$(mktemp -d)
name=csnap-replay-$$
loop=
cleanup() {
    if [[ -n "$loop" ]]; then
        "$concealer_init" close "$loop" "$name" "$work/mount"
        losetup -d "$loop"
    fi
    rm -rf "$work"
}
trap cleanup EXIT
truncate -s 32M "$work/raw"
loop=$(losetup --find --show "$work/raw")
"$concealer_init" open "$loop" "$name" "$work/mount"
# Exercise the filesystem, then unmount it so the raw sector test cannot
# interfere with the filesystem or read from the guest filesystem cache.
printf '%s' scratch > "$work/mount/probe"
test "$(cat "$work/mount/probe")" = scratch
umount "$work/mount"
cat >"$work/check.py" <<'PYTHON'
import errno
import mmap
import os
import sys

block_size = 4096
offset = 24 * 1024 * 1024
buffer = mmap.mmap(-1, block_size)
mapped = os.open(sys.argv[1], os.O_RDWR | os.O_DIRECT)
raw = os.open(sys.argv[2], os.O_RDWR | os.O_DIRECT)
snapshot_path = sys.argv[3]
phase = sys.argv[4]


def read_sector(fd):
    if os.preadv(fd, [buffer], offset) != block_size:
        raise SystemExit("short direct read")
    return buffer[:]


def write_sector(fd, data):
    buffer[:] = data
    if os.pwritev(fd, [buffer], offset) != block_size:
        raise SystemExit("short direct write")
    os.fsync(fd)


def reject(label):
    try:
        read_sector(mapped)
    except OSError as error:
        if error.errno not in (errno.EIO, errno.EBADMSG, errno.EILSEQ):
            raise
    else:
        raise SystemExit(f"accepted {label}")
    print(f"Protected scratch rejected {label}.")


size = os.lseek(raw, 0, os.SEEK_END)
with mmap.mmap(-1, size) as snapshot:
    if phase == "live":
        previous = os.urandom(block_size)
        write_sector(mapped, previous)
        if read_sector(mapped) != previous:
            raise SystemExit("guest did not read back the first write")
        if os.preadv(raw, [snapshot], 0) != size:
            raise SystemExit("short snapshot read")
        with open(snapshot_path, "wb") as saved:
            saved.write(snapshot)
        previous_ciphertext = snapshot[offset : offset + block_size]

        current = os.urandom(block_size)
        write_sector(mapped, current)
        if read_sector(mapped) != current:
            raise SystemExit("guest did not read back the second write")
        ciphertext = read_sector(raw)
        if ciphertext == previous_ciphertext:
            raise SystemExit("backing block did not change between writes")
        tampered = bytearray(ciphertext)
        tampered[0] ^= 1
        for label, data in (
            ("a host-modified ciphertext block", tampered),
            ("an older valid ciphertext block at the same address", previous_ciphertext),
        ):
            write_sector(raw, data)
            reject(label)
            write_sector(raw, ciphertext)
            if read_sector(mapped) != current:
                raise SystemExit("restoring the current block failed")
        label = "a previous whole-disk snapshot during the same boot"
    else:
        read_sector(mapped)
        with open(snapshot_path, "rb") as saved:
            if saved.readinto(snapshot) != size:
                raise SystemExit("short load of previous scratch snapshot")
        label = "a previous whole-disk snapshot after scratch was recreated"

    if os.pwritev(raw, [snapshot], 0) != size:
        raise SystemExit("short direct restore")
    os.fsync(raw)
    reject(label)
PYTHON
python3 "$work/check.py" "/dev/mapper/$name" "$loop" "$work/previous" live

# Re-run guest initialization against the same backing disk with a new key
# and detached tags, as the preparation guest does on a replacement boot.
"$concealer_init" close "$loop" "$name" "$work/mount"
"$concealer_init" open "$loop" "$name" "$work/mount"
test ! -e "$work/mount/probe"
umount "$work/mount"
python3 "$work/check.py" "/dev/mapper/$name" "$loop" "$work/previous" recreated
