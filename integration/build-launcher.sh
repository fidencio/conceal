#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# != 5 ]]; then
    echo "Usage: $0 REVISION both|tdx|snp BOOT_ASSETS QEMU_BASE@sha256:DIGEST OUTPUT_DIRECTORY" >&2
    exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
revision=$(git -C "$repo" rev-parse --verify "$1^{commit}")
image="concealer-$2"
case "$2" in
    both)
        firmware=both
        boot_firmware=(OVMF.inteltdx.fd OVMF.amdsev.fd)
        image=concealer
        ;;
    tdx)
        firmware=OVMF.inteltdx.fd
        boot_firmware=("$firmware")
        ;;
    snp)
        firmware=OVMF.amdsev.fd
        boot_firmware=("$firmware")
        ;;
    *) echo "Choose both, tdx, or snp" >&2; exit 2 ;;
esac
boot=$(cd "$3" && pwd)
[[ "$4" =~ @sha256:[a-f0-9]{64}$ ]] || {
    echo "Supply the approved QEMU base by digest" >&2
    exit 2
}

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
git -C "$repo" archive "$revision" | tar -xf - -C "$scratch"
assets="$scratch/concealer/daemonset/image"
boot_files=(vmlinuz guest.cpio.gz "${boot_firmware[@]}")
for file in "${boot_files[@]}"; do
    if [[ ! -s "$boot/$file" ]]; then
        echo "Missing or empty boot artifact: $boot/$file" >&2
        exit 1
    fi
    install -m 0644 "$boot/$file" "$assets/$file"
done
mkdir "$5"
output=$(cd "$5" && pwd)

docker buildx build --platform linux/amd64 --provenance=false \
    --build-arg "BASE_IMAGE=$4" --build-arg "FIRMWARE=$firmware" \
    --label "org.opencontainers.image.revision=$revision" \
    --tag "$image:$revision" \
    --output "type=oci,dest=$output/$image.oci.tar" \
    --metadata-file "$output/build.json" \
    -f "$assets/Dockerfile" "$scratch"
(cd "$assets" && shasum -a 256 "${boot_files[@]}") > "$output/boot.sha256"
