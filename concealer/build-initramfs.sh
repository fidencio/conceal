#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Assemble a guest initramfs from a minimal mkosi package set.
set -euo pipefail
if [[ $# != 4 ]]; then
    echo "Usage: $0 CONCEALER_INIT WORKER PROVISIONING_DIR OUTPUT.cpio.gz" >&2
    exit 2
fi
provision=$(realpath "$3")
output=$(realpath -m "$4")
here=$(cd "$(dirname "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
tree=$stage/mkosi.extra
install -d "$tree"/{dev,proc,sys,run,tmp,usr/bin,var/lib/concealer,etc/concealer,etc/ssl/certs,etc/containers,etc/systemd/system}
install -m 0644 "$here/mkosi.conf" "$stage/mkosi.conf"
install -m 0755 "$1" "$tree/usr/bin/concealer-init"
install -m 0755 "$2" "$tree/usr/bin/confidential-snapshotter"
ln -s concealer-init "$tree/usr/bin/seal-with-key"
install -m 0755 "$here/../test/local-seal.sh" "$tree/usr/bin/seal-layer"
install -m 0644 "$here"/systemd/* "$tree/etc/systemd/system/"
ln -s concealer.target "$tree/etc/systemd/system/default.target"
ln -s /usr/lib/systemd/systemd "$tree/init"
authority_config=$(python3 - "$provision/config.json" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    config = json.load(file)
    if config.get("key_repository"):
        authorities = [kind for kind in ("vault", "trustee") if config.get("worker_" + kind)]
        if (len(authorities) != 1 or not config.get("worker_authorization")
                or any(config.get(key) for key in ("tls_cert", "tls_key", "signing_key"))):
            sys.exit("Trustee worker provisioning requires one authority and authorization without static TLS or signing keys")
        print("worker-" + authorities[0] + ".json")
PYTHON
)
if [[ -n "$authority_config" ]]; then
    install -m 0755 "$provision/cdh-oneshot" "$tree/usr/bin/cdh-oneshot"
    install -m 0600 "$provision/cdh.toml" "$tree/etc/concealer/cdh.toml"
    install -m 0755 "$provision/ttrpc-aa" "$tree/usr/bin/ttrpc-aa"
    if [[ -r "$provision/aa.toml" ]]; then
        install -m 0600 "$provision/aa.toml" "$tree/etc/concealer/aa.toml"
    fi
fi
install -m 0640 "$provision/config.json" "$tree/etc/concealer/"
if [[ -n "$authority_config" ]]; then
    install -m 0644 "$provision/worker-authorization.json" "$provision/$authority_config" "$tree/etc/concealer/"
    if [[ -r "$provision/registry-network.json" ]]; then
        install -m 0644 "$provision/registry-network.json" "$tree/etc/concealer/"
    fi
    install -d "$tree/etc/systemd/coredump.conf.d"
    printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > "$tree/etc/systemd/coredump.conf.d/90-concealer.conf"
else
    install -m 0600 "$provision"/{tls.crt,tls.key,signing.key} "$tree/etc/concealer/"
fi
install -m 0644 "$provision/ca.crt" "$tree/etc/ssl/certs/ca-certificates.crt"
install -m 0644 "$provision/resolv.conf" "$tree/etc/resolv.conf"
if [[ -n "$authority_config" ]]; then
    if [[ -r "$provision/policy.json" ]]; then
        install -m 0644 "$provision/policy.json" "$tree/etc/containers/policy.json"
    else
        # A launcher can supply measured policy in its guest configuration.
        printf '%s\n' '{"default":[{"type":"reject"}]}' >"$tree/etc/containers/policy.json"
    fi
else
    printf '%s\n' '{"default":[{"type":"insecureAcceptAnything"}]}' >"$tree/etc/containers/policy.json"
fi
mkosi -C "$stage" -O "$stage/output" build
install -m 0600 "$stage/output/guest.cpio.gz" "$output"
