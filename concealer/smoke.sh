#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run as root on an aarch64 Linux test node with an isolated TAP.
set -euo pipefail
if [[ $# != 4 ]]; then
    echo "Usage: $0 CONCEALER_INIT WORKER CRI_TEST GUEST_KERNEL" >&2
    exit 2
fi
concealer_init=$(realpath "$1")
worker=$(realpath "$2")
cri_test=$(realpath "$3")
kernel=$(realpath "$4")
qemu=${QEMU:-qemu-system-aarch64}
case ${QEMU_ACCEL:-kvm} in
    kvm) machine=( -machine virt,accel=kvm,gic-version=host,its=off -cpu host ) ;;
    tcg) machine=( -machine virt,accel=tcg,gic-version=3,its=off -cpu max ) ;;
    *) echo "QEMU_ACCEL must be kvm or tcg" >&2; exit 2 ;;
esac
containerd=${CONTAINERD:-containerd}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
tap=csnap-prep0
tap_created=
registry=
vm=
daemon=
proxy=
wrapper=
cleanup() {
    local pid
    for pid in "$wrapper" "$daemon" "$proxy" "$vm" "$registry"; do
        if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
    done
    wait 2>/dev/null || true
    if [[ -n $tap_created ]]; then ip link delete "$tap"; fi
    echo "Preparation VM smoke logs and disposable disks: $work"
}
trap cleanup EXIT
mkdir "$work/config" "$work/registry-certs"
cp "$here/config.example.json" "$work/config/config.json"
touch "$work/config/resolv.conf"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=csnap-smoke \
    -addext 'subjectAltName=IP:10.203.0.1,IP:10.203.0.2' \
    -keyout "$work/config/tls.key" -out "$work/config/tls.crt" 2>/dev/null
cp "$work/config/tls.crt" "$work/config/ca.crt"
openssl genpkey -algorithm ED25519 -out "$work/config/signing.key"
openssl pkey -in "$work/config/signing.key" -pubout -out "$work/worker.pub"
"$here/build-initramfs.sh" "$concealer_init" "$worker" "$work/config" "$work/guest.cpio.gz"
gzip -dc "$work/guest.cpio.gz" | cpio -it --quiet >"$work/guest-files"
if grep -Eq '(^|/)(cdh-oneshot|ttrpc-aa|NVRC|kata-agent)$' "$work/guest-files"; then
    echo "fixture preparation image contains unexpected binaries" >&2
    exit 1
fi
truncate -s 512M "$work/scratch.raw"
ip tuntap add dev "$tap" mode tap
tap_created=yes
ip address add 10.203.0.1/24 dev "$tap"
ip link set dev "$tap" up
CONFIDENTIAL_LOCAL_REGISTRY_BIND=10.203.0.1 python3 "$here/../test/local-registry.py" \
    "$work/layers" "$work/expected-manifest" "$work/config/tls.crt" "$work/config/tls.key" \
    >"$work/registry.log" 2>&1 &
registry=$!
"$qemu" "${machine[@]}" \
    -smp 2 -m 768M -nodefaults -no-reboot -nographic -serial stdio \
    -kernel "$kernel" -initrd "$work/guest.cpio.gz" \
    -append 'console=ttyAMA0 rdinit=/init systemd.unit=concealer.target net.ifnames=0 panic=1' \
    -drive "id=scratch,file=$work/scratch.raw,format=raw,if=none" -device virtio-blk-device,drive=scratch \
    -netdev "tap,id=nic,ifname=$tap,script=no,downscript=no" -device virtio-net-device,netdev=nic \
    >"$work/guest.log" 2>&1 &
vm=$!
for _ in {1..480}; do
    if [[ $(curl --noproxy '*' --max-time 1 -s --cacert "$work/config/ca.crt" -o /dev/null -w '%{http_code}' https://10.203.0.2:35802) == 405 ]]; then
        break
    fi
    if ! kill -0 "$vm" 2>/dev/null; then tail -n 35 "$work/guest.log"; exit 1; fi
    sleep 0.25
done
test "$(curl --noproxy '*' --max-time 2 -s --cacert "$work/config/ca.crt" -o /dev/null -w '%{http_code}' https://10.203.0.2:35802)" = 405
grep -Eq 'systemd [0-9].*running in system mode' "$work/guest.log"
grep -Fq "scratch mounted at /var/lib/concealer" "$work/guest.log"
mkdir "$work/registry-certs/10.203.0.1:35801"
cat >"$work/registry-certs/10.203.0.1:35801/hosts.toml" <<TOML
server = "https://10.203.0.1:35801"
[host."https://10.203.0.1:35801"]
  capabilities = ["pull", "resolve"]
  ca = "$work/config/ca.crt"
TOML
cat >"$work/containerd.toml" <<TOML
version = 3
root = "$work/containerd"
state = "$work/state"
[grpc]
  address = "$work/containerd.sock"
[proxy_plugins.conceal]
  type = "snapshot"
  address = "$work/proxy.sock"
[plugins."io.containerd.cri.v1.images"]
  snapshotter = "overlayfs"
  use_local_image_pull = false
[plugins."io.containerd.cri.v1.images".registry]
  config_path = "$work/registry-certs"
TOML
"$worker" -socket "$work/proxy.sock" -root "$work/cache" >"$work/proxy.log" 2>&1 &
proxy=$!
for _ in {1..40}; do
    if [[ -S "$work/proxy.sock" ]]; then break; fi
    sleep 0.1
done
"$containerd" --config "$work/containerd.toml" >"$work/containerd.log" 2>&1 &
daemon=$!
SSL_CERT_FILE="$work/config/ca.crt" NO_PROXY="10.203.0.1,10.203.0.2" "$worker" \
    -cri-image-socket "$work/images.sock" -containerd-socket "$work/containerd.sock" -root "$work/cache" \
    -prepare-url https://10.203.0.2:35802 -worker-public-key "$work/worker.pub" >"$work/wrapper.log" 2>&1 &
wrapper=$!
for _ in {1..40}; do
    if [[ -S "$work/images.sock" && -S "$work/containerd.sock" ]]; then break; fi
    sleep 0.1
done
export CONFIDENTIAL_LOCAL_SOCKET="$work/containerd.sock"
export CONFIDENTIAL_LOCAL_IMAGE_SOCKET="$work/images.sock"
export CONFIDENTIAL_LOCAL_IMAGE=10.203.0.1:35801/smoke/image:latest
export CONFIDENTIAL_EXPECTED_MANIFEST
CONFIDENTIAL_EXPECTED_MANIFEST=$(cat "$work/expected-manifest")
CONFIDENTIAL_LOCAL_PHASE=pull "$cri_test" -test.v -test.run '^TestLocalOCI$'
mapfile -t blobs < <(find "$work/cache/blobs" -type f)
test "${#blobs[@]}" -eq 2
for blob in "${blobs[@]}"; do
    cryptsetup isLuks "$blob"
done
kill "$vm" "$registry"
wait "$vm" "$registry" 2>/dev/null || true
vm=
registry=
CONFIDENTIAL_LOCAL_PHASE=ready "$cri_test" -test.v -test.run '^TestLocalOCI$'
echo "systemd booted the preparation VM; CRI cached two encrypted layers and reports the image ready offline."
