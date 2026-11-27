#!/usr/bin/env bash
# Run as root on Linux with Skopeo, erofs-utils, cryptsetup, openssl, curl and Python 3.
set -euo pipefail
bindir=$(realpath "${1:?directory containing containerd, conceal, local.test and scripts}")
work=$(mktemp -d /tmp/csnap.XXXXXX)
registry_pid=
worker_pid=
proxy_pid=
containerd_pid=
wrapper_pid=
sandbox_pid=
cleanup() {
    set +e
    for p in "$wrapper_pid" "$containerd_pid" "$sandbox_pid" "$proxy_pid" "$worker_pid" "$registry_pid"; do
        if [[ -n "$p" ]]; then kill "$p" 2>/dev/null; fi
    done
    for m in a b; do
        umount "$work/root-$m" 2>/dev/null
        umount "$work/upper-$m" 2>/dev/null
        cryptsetup close "${work##*/}-upper-$m" 2>/dev/null
    done
    for i in 0 1; do
        umount "$work/lower-$i" 2>/dev/null
        veritysetup close "${work##*/}-erofs-$i" 2>/dev/null
        cryptsetup close "${work##*/}-lower-$i" 2>/dev/null
        veritysetup close "${work##*/}-verified-$i" 2>/dev/null
    done
    echo "Smoke test logs: $work"
}
trap cleanup EXIT
mkdir "$work/worker"
mkdir -m 700 "$work/keys"
export CONFIDENTIAL_LOCAL_KEYS="$work/keys"
export CONFIDENTIAL_LOCAL_SOCKET="$work/containerd.sock"
export CONFIDENTIAL_LOCAL_MOUNTS="$work/mounts.json"
export CONFIDENTIAL_LOCAL_IMAGE=127.0.0.1:35801/smoke/image:latest
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$work/signing.key"
openssl pkey -in "$work/signing.key" -pubout -out "$work/trusted-worker.pub"
worker_env=()
if [[ ${CONFIDENTIAL_LOCAL_COSIGN:-0} == 1 ]]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$work/publisher.key"
    openssl pkey -in "$work/publisher.key" -pubout -out "$work/publisher.pub"
    mkdir -p "$work/worker-config/containers"
    python3 - "$work/publisher.pub" > "$work/worker-config/containers/policy.json" <<'PYTEST'
import json
import sys

json.dump({"default": [{"type": "reject"}], "transports": {"docker": {
    "127.0.0.1:35801/smoke/image": [{"type": "sigstoreSigned", "keyPath": sys.argv[1]}],
}}}, sys.stdout)
PYTEST
    export CONFIDENTIAL_LOCAL_COSIGN_KEY="$work/publisher.key"
    worker_env+=("XDG_CONFIG_HOME=$work/worker-config")
fi
python3 "$bindir/local-registry.py" "$work/layers" "$work/expected-manifest" \
    "$work/tls.crt" "$work/tls.key" >"$work/registry.log" 2>&1 &
registry_pid=$!
unset CONFIDENTIAL_LOCAL_COSIGN_KEY
start_worker() {
    env "${worker_env[@]}" SSL_CERT_FILE="$work/tls.crt" "$bindir/conceal" -worker-listen localhost:35802 -worker-cert "$work/tls.crt" -worker-key "$work/tls.key" \
        -worker-registry 127.0.0.1:35801 -root "$work/worker" -worker-seal "$bindir/local-seal.sh" \
        -worker-signing-key "$work/signing.key" >>"$work/worker.log" 2>&1 &
    worker_pid=$!
}
start_worker
"$bindir/conceal" -socket "$work/proxy.sock" -root "$work/cache" \
    -upper-size 50331648 >"$work/proxy.log" 2>&1 &
proxy_pid=$!
case "$(uname -m)" in
    aarch64) platform=linux/arm64 ;;
    x86_64) platform=linux/amd64 ;;
    *) echo "unsupported smoke-test architecture" >&2; exit 1 ;;
esac
mkdir -p "$work/certs.d/127.0.0.1:35801"
cat >"$work/certs.d/127.0.0.1:35801/hosts.toml" <<TOML
server = "https://127.0.0.1:35801"
[host."https://127.0.0.1:35801"]
  capabilities = ["pull", "resolve"]
  ca = "$work/tls.crt"
TOML
export CONFIDENTIAL_LOCAL_SANDBOX_SOCKET="$work/sandbox.sock"
"$bindir/local.test" -test.run '^TestLocalSandboxController$' >"$work/sandbox.log" 2>&1 &
sandbox_pid=$!
cat >"$work/test-shim" <<'SHIM'
#!/bin/sh
for arg in "$@"; do
    case "$arg" in
        start)
            printf '{"version":3,"address":"unix://%s","protocol":"ttrpc"}' "$CONFIDENTIAL_LOCAL_SANDBOX_SOCKET"
            exit 0 ;;
        delete) exit 0 ;;
    esac
done
exit 1
SHIM
chmod 0700 "$work/test-shim"
cat >"$work/config.toml" <<TOML
version = 3
root = "$work/containerd"
state = "$work/state"
[debug]
  level = "debug"
[grpc]
  address = "$CONFIDENTIAL_LOCAL_SOCKET"
[proxy_plugins.conceal]
  type = "snapshot"
  address = "$work/proxy.sock"
[plugins."io.containerd.cri.v1.images"]
  snapshotter = "native"
  use_local_image_pull = false
# Stock 2.3 still resolves a host-side pause image for Sandbox API runtimes.
# The public launcher fixture is preloaded natively before the offline phase.
[plugins."io.containerd.cri.v1.images".pinned_images]
  sandbox = "127.0.0.1:35801/smoke/image:launcher"
[plugins."io.containerd.cri.v1.images".registry]
  config_path = "$work/certs.d"
[plugins."io.containerd.cri.v1.runtime"]
  ignore_image_defined_volumes = true
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
  snapshotter = "native"
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.confidential]
  runtime_type = "$work/test-shim"
  sandboxer = "shim"
  snapshotter = "conceal"
[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "$platform"
  snapshotter = "conceal"
  differ = "walking"
[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "$platform"
  snapshotter = "native"
  differ = "walking"
TOML
"$bindir/containerd" --config "$work/config.toml" >"$work/containerd.log" 2>&1 &
containerd_pid=$!
for _ in {1..50}; do
    if [[ -S "$CONFIDENTIAL_LOCAL_SOCKET" && -S "$CONFIDENTIAL_LOCAL_SANDBOX_SOCKET" ]] && curl -fsS --cacert "$work/tls.crt" https://127.0.0.1:35801/v2/ >/dev/null 2>&1 &&
        [[ $(curl -sS --cacert "$work/tls.crt" -o /dev/null -w '%{http_code}' https://localhost:35802) == 405 ]]; then
        break
    fi
    sleep 0.2
done
start_wrapper() {
    SSL_CERT_FILE="$work/tls.crt" "$bindir/conceal" -cri-image-socket "$work/images.sock" \
        -containerd-socket "$CONFIDENTIAL_LOCAL_SOCKET" -root "$work/cache" \
        -native-snapshotter native -prepare-url "$1" -worker-public-key "$work/trusted-worker.pub" >>"$work/wrapper.log" 2>&1 &
    wrapper_pid=$!
    for _ in {1..50}; do
        if [[ -S "$work/images.sock" ]]; then return; fi
        sleep 0.2
    done
    return 1
}
export CONFIDENTIAL_LOCAL_IMAGE_SOCKET="$work/images.sock"
start_wrapper https://localhost:35802
expected_manifest=$(cat "$work/expected-manifest")
CONFIDENTIAL_LOCAL_IMAGE_SOCKET= CONFIDENTIAL_LOCAL_PHASE=unstaged \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
test -z "$(find "$work/worker" -mindepth 1 -maxdepth 1 -print -quit)"
CONFIDENTIAL_EXPECTED_MANIFEST="$expected_manifest" CONFIDENTIAL_LOCAL_PHASE=pull "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
# A shared CRI image record must not satisfy native readiness for a
# confidential-only image. An explicit native pull should still work later.
for handler in "" runc; do
    CONFIDENTIAL_LOCAL_RUNTIME_HANDLER="$handler" CONFIDENTIAL_LOCAL_PHASE=absent \
        "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
done
CONFIDENTIAL_LOCAL_PHASE=legacy-confidential "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
grep -F 'using transfer service' "$work/containerd.log" | grep -Fq "$CONFIDENTIAL_LOCAL_IMAGE"
for i in 0 1; do
    test -s "$work/cache/descriptors/${expected_manifest#sha256:}/$i.json"
done

test -z "$(find "$work/worker" -mindepth 1 -maxdepth 1 -print -quit)"
kill "$worker_pid"
wait "$worker_pid" 2>/dev/null || true
mv "$work/worker" "$work/worker-before-restart"
mkdir "$work/worker"
start_worker
for _ in {1..50}; do
    if [[ $(curl -sS --cacert "$work/tls.crt" -o /dev/null -w '%{http_code}' https://localhost:35802 2>/dev/null) == 405 ]]; then
        break
    fi
    kill -0 "$worker_pid"
    sleep 0.2
done

# This second manifest has a different image config and the same layer chain.
# First pull it through the backend to reproduce a cache entry that bypassed
# descriptor publication. The wrapper must hide it until it can finish the pull.
warm_ref=127.0.0.1:35801/smoke/image:warm-alias
warm_manifest=$(curl -fsSI --cacert "$work/tls.crt" "https://127.0.0.1:35801/v2/smoke/image/manifests/warm-alias" |
    awk -F ': ' 'tolower($1) == "docker-content-digest" { sub(/\r$/, "", $2); print $2 }')
test -n "$warm_manifest"
test "$warm_manifest" != "$expected_manifest"
CONFIDENTIAL_LOCAL_IMAGE_SOCKET= CONFIDENTIAL_LOCAL_IMAGE="$warm_ref" CONFIDENTIAL_EXPECTED_MANIFEST="$warm_manifest" \
    CONFIDENTIAL_LOCAL_PHASE=pull "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
grep -F 'using transfer service' "$work/containerd.log" | grep -Fq "$warm_ref"
test ! -e "$work/cache/descriptors/${warm_manifest#sha256:}"
warm_check() {
    CONFIDENTIAL_LOCAL_IMAGE="$warm_ref" CONFIDENTIAL_EXPECTED_MANIFEST="$warm_manifest" \
        CONFIDENTIAL_LOCAL_PHASE="$1" "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
}
warm_check absent
kill "$wrapper_pid"
wait "$wrapper_pid" 2>/dev/null || true
start_wrapper https://localhost:1
warm_check pull-fails
warm_check absent
kill "$wrapper_pid"
wait "$wrapper_pid" 2>/dev/null || true
start_wrapper https://localhost:35802
warm_check pull
index_manifest=$(curl -fsSI --cacert "$work/tls.crt" https://127.0.0.1:35801/v2/smoke/image/manifests/warm-index |
    awk -F ': ' 'tolower($1) == "docker-content-digest" { sub(/\r$/, "", $2); print $2 }')
CONFIDENTIAL_LOCAL_IMAGE=127.0.0.1:35801/smoke/image:warm-index CONFIDENTIAL_EXPECTED_MANIFEST="$index_manifest" \
    CONFIDENTIAL_LOCAL_PHASE=pull "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
test ! -e "$work/cache/descriptors/${index_manifest#sha256:}"
while read -r layer; do
    # The image config can be read again, but neither compressed layer can.
    test "$(grep -c "GET /v2/.*blobs/sha256:$layer " "$work/registry.log")" -eq 1
done < "$work/layers"
for i in 0 1; do
    test -s "$work/cache/descriptors/${warm_manifest#sha256:}/$i.json"
done
echo "Warm CRI pull reused both encrypted layers after worker replacement"
# A repacked Docker schema 2 image can share the same ciphertext once
# the worker verifies both of its DiffIDs.
repacked_ref=127.0.0.1:35801/smoke/image:repacked
repacked_manifest=$(curl -fsSI --cacert "$work/tls.crt" https://127.0.0.1:35801/v2/smoke/image/manifests/repacked |
    awk -F ': ' 'tolower($1) == "docker-content-digest" { sub(/\r$/, "", $2); print $2 }')
CONFIDENTIAL_LOCAL_IMAGE="$repacked_ref" CONFIDENTIAL_EXPECTED_MANIFEST="$repacked_manifest" \
    CONFIDENTIAL_LOCAL_PHASE=pull "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
for i in 0 1; do
    test -s "$work/cache/descriptors/${repacked_manifest#sha256:}/$i.json"
done
curl -fsS --cacert "$work/tls.crt" "https://127.0.0.1:35801/v2/smoke/image/manifests/$repacked_manifest" |
    python3 -c 'import json, sys; print(*(layer["digest"].split(":")[1] for layer in json.load(sys.stdin)["layers"]), sep="\n")' \
    > "$work/repacked-layers"
while read -r layer; do
    test "$(grep -c "GET /v2/.*blobs/sha256:$layer " "$work/registry.log")" -eq 1
done < "$work/repacked-layers"
bad_warm_ref=127.0.0.1:35801/smoke/image:bad-warm
CONFIDENTIAL_LOCAL_IMAGE="$bad_warm_ref" CONFIDENTIAL_LOCAL_PHASE=pull-fails \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
CONFIDENTIAL_LOCAL_IMAGE="$bad_warm_ref" CONFIDENTIAL_LOCAL_PHASE=absent \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
grep -q 'OCI DiffID mismatch' "$work/worker.log"
bad_diff=$(printf 'sha256:%064d' 0)
bad_manifest=$(curl -fsSI --cacert "$work/tls.crt" https://127.0.0.1:35801/v2/smoke/image/manifests/bad-diff |
    awk -F ': ' 'tolower($1) == "docker-content-digest" { sub(/\r$/, "", $2); print $2 }')
read -r base_layer < "$work/layers"
bad_request=$(printf '{"image":"%s","manifest":"%s","layer":"sha256:%s","chain_id":"%s"}' \
    "$CONFIDENTIAL_LOCAL_IMAGE" "$bad_manifest" "$base_layer" "$bad_diff")
test "$(curl -sS --cacert "$work/tls.crt" -H 'Content-Type: application/json' \
    --data "$bad_request" -o /dev/null -w '%{http_code}' https://localhost:35802)" = 502
grep -q 'OCI DiffID mismatch' "$work/worker.log"
test ! -e "$work/worker/${bad_diff#sha256:}.layer"
test -z "$(find "$work/worker" -maxdepth 1 -name '.prepare-*' -print -quit)"
while read -r layer; do
    test ! -e "$work/containerd/io.containerd.content.v1.content/blobs/sha256/$layer"
done < <(cat "$work/layers" "$work/repacked-layers")
# Everything persisted on the proxy's side must be metadata or a LUKS image.
mapfile -t lowers < <(find "$work/cache/blobs" -type f -print)
test "${#lowers[@]}" -eq 2
for lower in "${lowers[@]}"; do
    cryptsetup isLuks "$lower"
done
test -z "$(find "$work/cache" "$work/containerd" -type f \
    \( -name '*.tar' -o -name '*.erofs' -o -name '*.key' \) -print -quit)"
python3 - "$work/keys" "$work/cache" "$work/containerd" "$work/wrapper.log" "$work/containerd.log" <<'PYTEST'
import pathlib
import sys

keys = [p.read_bytes() for p in pathlib.Path(sys.argv[1]).iterdir()]
assert len(keys) == 2
plaintext = b"conceal-fixture-layer-plaintext-v1"
metadata = b"conceal-fixture-public-config-v1"
visible_config = False
for target in map(pathlib.Path, sys.argv[2:]):
    paths = target.rglob("*") if target.is_dir() else (target,)
    for path in paths:
        if not path.is_file():
            continue
        blob = path.read_bytes()
        assert all(key not in blob for key in keys), f"layer key in {path}"
        assert plaintext not in blob, f"source plaintext in {path}"
        if target == pathlib.Path(sys.argv[3]) and metadata in blob:
            visible_config = True
assert visible_config, "expected original OCI config to be visible in containerd"
PYTEST
kill "$worker_pid"
wait "$worker_pid" 2>/dev/null || true
worker_pid=
# Use the exact same reference with runc. Its pull must succeed while the
# preparation worker is offline and must leave the confidential copy ready.
CONFIDENTIAL_LOCAL_RUNTIME_HANDLER=runc CONFIDENTIAL_EXPECTED_MANIFEST="$expected_manifest" \
    CONFIDENTIAL_LOCAL_PHASE=pull "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
CONFIDENTIAL_LOCAL_RUNTIME_HANDLER=runc CONFIDENTIAL_LOCAL_PHASE=native-snapshot \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
CONFIDENTIAL_LOCAL_RUNTIME_HANDLER= CONFIDENTIAL_LOCAL_PHASE=ready \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
CONFIDENTIAL_LOCAL_PHASE=ready "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
# A normal image loaded directly into containerd must remain visible
# through the wrapper's default image endpoint for imagePullPolicy: Never.
launcher_ref=127.0.0.1:35801/smoke/image:launcher
launcher_manifest=$(curl -fsSI --cacert "$work/tls.crt" "https://127.0.0.1:35801/v2/smoke/image/manifests/launcher" |
    awk -F ': ' 'tolower($1) == "docker-content-digest" { sub(/\r$/, "", $2); print $2 }')
CONFIDENTIAL_LOCAL_IMAGE_SOCKET= CONFIDENTIAL_LOCAL_RUNTIME_HANDLER= CONFIDENTIAL_LOCAL_IMAGE="$launcher_ref" \
    CONFIDENTIAL_EXPECTED_MANIFEST="$launcher_manifest" CONFIDENTIAL_LOCAL_PHASE=pull \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
CONFIDENTIAL_LOCAL_RUNTIME_HANDLER= CONFIDENTIAL_LOCAL_IMAGE="$launcher_ref" CONFIDENTIAL_LOCAL_PHASE=ready \
    "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
echo "runc and the confidential handler resolved the same image with separate snapshots"
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry_pid=
warm_check ready
CONFIDENTIAL_LOCAL_IMAGE="$warm_ref" CONFIDENTIAL_LOCAL_PHASE=offline "$bindir/local.test" -test.v -test.run '^TestLocalOCI$'
# The registry is stopped: the preloaded public pause record must resolve locally.
echo "Offline CRI sandbox and container creation passed through Sandbox API"

python3 -c 'import json,sys; print(*(m["Source"] for r in json.load(open(sys.argv[1])) for m in r),sep="\n")' \
    "$work/mounts.json" > "$work/paths"
mapfile -t source < "$work/paths"
verify_mounts() {
    "$bindir/conceal" -verify-mounts -root "$work/cache" \
        -expected-manifest "$1" -worker-public-key "$work/trusted-worker.pub" < "$2"
}
verify_mounts "$expected_manifest" "$work/mounts.json" > "$work/verified.tsv"
verify_mounts "$warm_manifest" "$work/mounts.json" > "$work/warm-verified.tsv"
cmp "$work/verified.tsv" "$work/warm-verified.tsv"
verify_mounts "$repacked_manifest" "$work/mounts.json" > "$work/repacked-verified.tsv"
cmp "$work/verified.tsv" "$work/repacked-verified.tsv"

# Modify the signature on an otherwise intact descriptor.
first_descriptor="$work/cache/descriptors/${expected_manifest#sha256:}/0.json"
cp "$first_descriptor" "$work/original-descriptor.json"
chmod u+w "$first_descriptor"
python3 - "$first_descriptor" <<'PYTEST'
import base64
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
envelope = json.loads(path.read_text())
signature = bytearray(base64.b64decode(envelope["signature"]))
signature[0] ^= 1
envelope["signature"] = base64.b64encode(signature).decode()
path.write_text(json.dumps(envelope))
PYTEST
if verify_mounts "$expected_manifest" "$work/mounts.json" > /dev/null 2>"$work/bad-signature.log"; then
    echo "accepted an invalid descriptor signature" >&2
    exit 1
fi
grep -q "invalid layer descriptor signature" "$work/bad-signature.log"
mv "$work/original-descriptor.json" "$first_descriptor"

# Reuse an authentic signature under another name to exercise image binding.
wrong_manifest=sha256:$(printf '0%.0s' {1..64})
cp -R "$work/cache/descriptors/${expected_manifest#sha256:}" \
    "$work/cache/descriptors/${wrong_manifest#sha256:}"
if verify_mounts "$wrong_manifest" "$work/mounts.json" > /dev/null 2>"$work/wrong-image.log"; then
    echo "accepted a signed descriptor for a different image" >&2
    exit 1
fi
grep -q "does not match authorized image" "$work/wrong-image.log"

python3 - "$work/mounts.json" "$work/swapped.json" <<'PYTEST'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    groups = json.load(source)
groups[1][0], groups[1][1] = groups[1][1], groups[1][0]
with open(sys.argv[2], "w", encoding="utf-8") as out:
    json.dump(groups, out)
PYTEST
if verify_mounts "$expected_manifest" "$work/swapped.json" > /dev/null 2>"$work/swapped.log"; then
    echo "accepted swapped backing files" >&2
    exit 1
fi
grep -q "backing does not match signed layer" "$work/swapped.log"

i=0
while IFS=$'\t' read -r blob diff blocks salt root erofs_blocks erofs_salt erofs_root; do
    source_file="$work/cache/blobs/$blob"
    options=(--no-superblock --format=1 --hash=sha256 --data-block-size=4096
        --hash-block-size=4096 --data-blocks="$blocks" --hash-offset="$((blocks * 4096))" --salt="$salt")
    if [[ "$i" == 0 ]]; then
        cp "$source_file" "$work/tampered.img"
        chmod u+w "$work/tampered.img"
        python3 - "$work/tampered.img" <<'PYTEST'
import sys

with open(sys.argv[1], "r+b") as file:
    file.seek(4096)
    byte = file.read(1)
    file.seek(4096)
    file.write(bytes([byte[0] ^ 1]))
PYTEST
        if veritysetup verify "${options[@]}" "$work/tampered.img" "$work/tampered.img" "$root" \
            >"$work/tamper.log" 2>&1; then
            echo "dm-verity accepted a modified block" >&2
            exit 1
        fi
        grep -qi "verification failed" "$work/tamper.log"
        rm -f "$work/tampered.img"
    fi
    verified="${work##*/}-verified-$i"
    veritysetup open "${options[@]}" "$source_file" "$verified" "$source_file" "$root"
    mkdir "$work/lower-$i"
    cryptsetup open --readonly --key-file "$work/keys/$diff" "/dev/mapper/$verified" "${work##*/}-lower-$i"
    decrypted="/dev/mapper/${work##*/}-lower-$i"
    test "$erofs_blocks" -gt 0
    test "${#erofs_salt}" -eq 64
    # Read geometry from the superblock, as the containerd EROFS reader does.
    inner="${work##*/}-erofs-$i"
    veritysetup open --hash-offset="$((erofs_blocks * 4096))" "$decrypted" "$inner" "$decrypted" "$erofs_root"
    mount -t erofs -o ro "/dev/mapper/$inner" "$work/lower-$i"
    i=$((i + 1))
done < "$work/verified.tsv"
test "$i" -eq 2
echo "Rejected invalid signatures, wrong-image descriptors, swapped layers, and modified ciphertext"
for pair in a:2 b:5; do
    m=${pair%:*}
    i=${pair#*:}
    upper="$work/upper-$m"
    map="${work##*/}-upper-$m"
    mkdir "$upper" "$work/root-$m"
    openssl rand -out "$work/key-$m" 32
    cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --key-file "$work/key-$m" "${source[i]}"
    cryptsetup open --key-file "$work/key-$m" "${source[i]}" "$map"
    mkfs.ext4 -q "/dev/mapper/$map"
    mount "/dev/mapper/$map" "$upper"
    mkdir "$upper/diff" "$upper/work"
    mount -t overlay overlay -o "lowerdir=$work/lower-0:$work/lower-1,upperdir=$upper/diff,workdir=$upper/work" "$work/root-$m"
    test "$(cat "$work/root-$m/base")" = base
    test "$(cat "$work/root-$m/top")" = top
    test "$(cat "$work/root-$m/conceal-visibility")" = conceal-fixture-layer-plaintext-v1
    test ! -e "$work/root-$m/removed"
done
echo private > "$work/root-a/only-a"
test ! -e "$work/root-b/only-a"
echo "Offline mount passed: both roots share encrypted lowers and writes stay private"
