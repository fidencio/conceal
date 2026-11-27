#!/usr/bin/env bash
# Test fixture only. Keys are files in the trusted worker's test directory.
set -euo pipefail
input=${1:?EROFS image}
output=${2:?ciphertext image}
diff=${3:?layer DiffID}
map=csnap-seal-$$
key=$(mktemp "$CONFIDENTIAL_LOCAL_KEYS/.key.XXXXXX")
trap 'cryptsetup close "$map" 2>/dev/null || true; rm -f "$key"' EXIT
openssl rand -out "$key" 32
truncate -s "$(( $(stat -c %s "$input") + 32 * 1024 * 1024 ))" "$output"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$key" "$output"
cryptsetup open --key-file "$key" "$output" "$map"
dd if="$input" of="/dev/mapper/$map" bs=1M conv=fsync status=none
cryptsetup close "$map"
mv "$key" "$CONFIDENTIAL_LOCAL_KEYS/${diff#sha256:}"
