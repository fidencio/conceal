#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: $0 LINUX_AMD64_BINARIES OUTPUT_DIRECTORY" >&2
    exit 2
fi

# The build must embed its exact clean source revision.
go_bin=${GO:-go}
revision=$("$go_bin" version -m "$1/conceal" | awk -F= '/vcs.revision=/{print $2}')
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
for binary in conceal concealer-device-plugin concealer-init; do
    metadata=$("$go_bin" version -m "$1/$binary")
    grep -Eq 'GOOS=linux$' <<<"$metadata"
    grep -Eq 'GOARCH=amd64$' <<<"$metadata"
    grep -Eq 'CGO_ENABLED=0$' <<<"$metadata"
    grep -Fq "vcs.revision=$revision" <<<"$metadata"
    grep -Eq 'vcs.modified=false$' <<<"$metadata"
done

binaries=$(cd "$1" && pwd)
mkdir "$2"
output=$(cd "$2" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

package() (
    local name=$1 entrypoint=$2
    shift 2
    mkdir -p "$scratch/$name/rootfs/usr/local/bin"
    cd "$scratch/$name"
    for binary in "$@"; do
        install -m 0755 "$binaries/$binary" "rootfs/usr/local/bin/$binary"
    done
    # Keep one ordinary OCI filesystem layer. The diff ID hashes this tar.
    COPYFILE_DISABLE=1 tar -cf layer.tar -C rootfs usr
    local diff_id
    diff_id=$(shasum -a 256 layer.tar | awk '{print $1}')
    python3 - "$diff_id" "$entrypoint" "$revision" > config.json <<'PY'
import json
import sys
diff_id, entrypoint, revision = sys.argv[1:]
config = {"Labels": {"org.opencontainers.image.revision": revision}}
if entrypoint:
    config["Entrypoint"] = [entrypoint]
print(json.dumps({
    "architecture": "amd64",
    "os": "linux",
    "config": config,
    "rootfs": {"type": "layers", "diff_ids": [f"sha256:{diff_id}"]},
}))
PY
    oras push --oci-layout "$name:$revision" \
        --config config.json:application/vnd.oci.image.config.v1+json \
        layer.tar:application/vnd.oci.image.layer.v1.tar >&2
    local digest
    digest=$(oras manifest fetch --descriptor --oci-layout "$name:$revision" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["digest"])')
    tar -cf "$output/$name.oci.tar" -C "$name" oci-layout index.json blobs
    printf '%s\t%s\t%s\n' "$name" "$revision" "$digest"
)

{
    package conceal /usr/local/bin/conceal conceal
    package concealer-device-plugin /usr/local/bin/concealer-device-plugin concealer-device-plugin
    package concealer-tools "" conceal concealer-init
} > "$output/images.tsv"
(cd "$output" && shasum -a 256 ./*.oci.tar > SHA256SUMS)
