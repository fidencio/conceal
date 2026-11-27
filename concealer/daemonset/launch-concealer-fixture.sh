#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu

boot=/var/lib/concealer-fixture
endpoint=https://127.0.0.1:35802
if [ "${1:-}" = ready ]; then
    status=$(curl --noproxy '*' --silent --show-error --max-time 2 \
        --cacert "$boot/worker-ca.crt" --output /dev/null --write-out '%{http_code}' "$endpoint")
    test "$status" = 405
    exit
fi

test -c /dev/kvm
test -r "$boot/vmlinux"
test -r "$boot/guest.cpio.gz"
test -r "$boot/worker-ca.crt"

scratch=/scratch/preparation.raw
# emptyDir survives container restarts. Every guest boot starts with fresh scratch.
umask 077
truncate -s 0 "$scratch"
truncate -s "${SCRATCH_SIZE:-1G}" "$scratch"

exec qemu-system-aarch64 \
    -machine virt,accel=kvm,gic-version=host,its=off -cpu host \
    -smp "${VM_CPUS:-2}" -m "${VM_MEMORY_MIB:-768}" \
    -nodefaults -no-reboot -nographic -serial stdio -monitor none \
    -kernel "$boot/vmlinux" -initrd "$boot/guest.cpio.gz" \
    -append 'console=ttyAMA0 rdinit=/init systemd.unit=concealer.target net.ifnames=0 panic=1' \
    -drive "id=scratch,file=$scratch,format=raw,if=none" -device virtio-blk-device,drive=scratch \
    -netdev 'user,id=nic,ipv6=off,hostfwd=tcp:127.0.0.1:35802-10.0.2.15:35802' \
    -device virtio-net-device,netdev=nic
