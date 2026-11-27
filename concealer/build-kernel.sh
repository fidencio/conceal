#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 LINUX_SOURCE KATA_KERNEL_CONFIG BOOT_ASSETS" >&2
    exit 2
fi

source_dir=$(cd -- "$1" && pwd)
base_config=$2
boot_assets=$3
jobs=${CONCEAL_KERNEL_JOBS:-$(getconf _NPROCESSORS_ONLN)}
if [[ ! -x "$source_dir/scripts/config" || ! -s "$base_config" ]]; then
    echo "Supply a Linux source tree and its matching Kata kernel config" >&2
    exit 2
fi

build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
cp "$base_config" "$build/.config"
"$source_dir/scripts/config" --file "$build/.config" --enable DM_ZERO --enable DM_SNAPSHOT
make -C "$source_dir" O="$build" ARCH=x86 olddefconfig
for option in DM_ZERO DM_SNAPSHOT; do
    if ! grep -Fxq "CONFIG_$option=y" "$build/.config"; then
        echo "Concealer requires CONFIG_$option=y after Kconfig resolution" >&2
        exit 1
    fi
done
make -C "$source_dir" O="$build" ARCH=x86 -j "$jobs" bzImage

mkdir -p "$boot_assets"
install -m 0644 "$build/arch/x86/boot/bzImage" "$boot_assets/vmlinuz"
install -m 0644 "$build/.config" "$boot_assets/vmlinuz.config"
sha256sum "$boot_assets/vmlinuz" "$boot_assets/vmlinuz.config"
