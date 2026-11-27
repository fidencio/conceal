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
import os
import subprocess
import sys

block_size = 4096
offset = 24 * 1024 * 1024
mapped = os.open(sys.argv[1], os.O_RDWR)
raw = os.open(sys.argv[2], os.O_RDWR)
snapshot_path = sys.argv[3]
phase = sys.argv[4]


def read_at(fd, position, size):
    # Flush the Linux block cache after out-of-band writes to the backing disk.
    subprocess.run(["blockdev", "--flushbufs", f"/proc/{os.getpid()}/fd/{fd}"], check=True)
    data = os.pread(fd, size, position)
    if len(data) != size:
        raise SystemExit("short block read")
    return data


def write_at(fd, position, data):
    if os.pwrite(fd, data, position) != len(data):
        raise SystemExit("short block write")
    os.fsync(fd)


def reject(label):
    try:
        read_at(mapped, offset, block_size)
    except OSError as error:
        if error.errno not in (errno.EIO, errno.EBADMSG, errno.EILSEQ):
            raise
    else:
        raise SystemExit(f"accepted {label}")
    print(f"Protected scratch rejected {label}.")


size = os.lseek(raw, 0, os.SEEK_END)
if phase == "live":
    previous = os.urandom(block_size)
    write_at(mapped, offset, previous)
    if read_at(mapped, offset, block_size) != previous:
        raise SystemExit("guest did not read back the first write")
    snapshot = read_at(raw, 0, size)
    with open(snapshot_path, "wb") as saved:
        saved.write(snapshot)

    current = os.urandom(block_size)
    write_at(mapped, offset, current)
    if read_at(mapped, offset, block_size) != current:
        raise SystemExit("guest did not read back the second write")
    backing = read_at(raw, 0, size)
    # dm-snapshot can place the changed sector anywhere on the COW device.
    changed = [pos for pos in range(0, size, block_size)
               if backing[pos:pos + block_size] != snapshot[pos:pos + block_size]]
    if len(changed) != 1:
        raise SystemExit(f"expected one changed backing block, got {len(changed)}")
    physical = changed[0]
    ciphertext = backing[physical:physical + block_size]
    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    for label, data in (
        ("a host-modified ciphertext block", tampered),
        ("an older valid ciphertext block at the same address", snapshot[physical:physical + block_size]),
    ):
        write_at(raw, physical, data)
        reject(label)
        write_at(raw, physical, ciphertext)
        if read_at(mapped, offset, block_size) != current:
            raise SystemExit("restoring the current block failed")
    label = "a previous whole-disk snapshot during the same boot"
else:
    # Allocate a COW chunk in the new mapping before replaying old ciphertext.
    write_at(mapped, offset, os.urandom(block_size))
    with open(snapshot_path, "rb") as saved:
        snapshot = saved.read()
    if len(snapshot) != size:
        raise SystemExit("short load of previous scratch snapshot")
    label = "a previous whole-disk snapshot after scratch was recreated"

write_at(raw, 0, snapshot)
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
