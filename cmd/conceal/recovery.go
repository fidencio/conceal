// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/opencontainers/go-digest"
)

const (
	recoveryHeader    = "X-Confidential-Recovery"
	maxRecoveryRecord = 8 << 10
)

type recoveryEntry struct {
	Backing  digest.Digest `json:"backing"`
	Envelope []byte        `json:"envelope"`
}

type recoveryPayload struct {
	Descriptor []byte `json:"descriptor"`
	MediaType  string `json:"media_type"`
}

type recoveryKeys struct {
	idKey []byte
	aead  cipher.AEAD
}

func newRecoveryKeys(signing ed25519.PrivateKey, repository string) (recoveryKeys, error) {
	seed := signing.Seed()
	defer clear(seed)
	return recoveryFromRoot(seed, repository)
}

func recoveryFromRoot(seed []byte, repository string) (recoveryKeys, error) {
	if len(seed) != 32 {
		return recoveryKeys{}, fmt.Errorf("recovery key must be 32 bytes")
	}
	keys, err := hkdf.Key(sha256.New, seed, []byte(repository), "confidential-snapshotter/recovery/v1", 64)
	if err != nil {
		return recoveryKeys{}, err
	}
	idKey := append([]byte(nil), keys[:32]...)
	defer clear(keys)
	block, err := aes.NewCipher(keys[32:])
	if err != nil {
		return recoveryKeys{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return recoveryKeys{idKey: idKey, aead: aead}, err
}

func (k recoveryKeys) id(diff digest.Digest) digest.Digest {
	mac := hmac.New(sha256.New, k.idKey)
	mac.Write([]byte(diff))
	return digest.NewDigestFromEncoded(digest.SHA256, hex.EncodeToString(mac.Sum(nil)))
}

func (k recoveryKeys) seal(diff digest.Digest, payload recoveryPayload) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return k.aead.Seal(nil, nil, raw, []byte(k.id(diff))), nil
}

func (k recoveryKeys) open(diff digest.Digest, data []byte) (recoveryPayload, error) {
	var payload recoveryPayload
	if len(data) == 0 || len(data) > maxRecoveryRecord {
		return payload, fmt.Errorf("missing or oversized recovery envelope")
	}
	raw, err := k.aead.Open(nil, nil, data, []byte(k.id(diff)))
	if err != nil {
		return payload, fmt.Errorf("authenticate recovery envelope: %w", err)
	}
	return payload, json.Unmarshal(raw, &payload)
}

func recoveryPath(root string, id digest.Digest) string {
	return filepath.Join(root, "recovery", id.Encoded())
}

func readRecoveryEntry(root string, id digest.Digest) (recoveryEntry, error) {
	var entry recoveryEntry
	if !validWorkerDigest(id) {
		return entry, fmt.Errorf("invalid recovery handle")
	}
	path := recoveryPath(root, id)
	info, err := os.Lstat(path)
	if err != nil {
		return entry, err
	}
	if !info.Mode().IsRegular() || info.Size() > 2*maxRecoveryRecord {
		return entry, fmt.Errorf("invalid recovery cache file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return entry, err
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		return entry, err
	}
	if !validWorkerDigest(entry.Backing) || len(entry.Envelope) == 0 || len(entry.Envelope) > maxRecoveryRecord {
		return entry, fmt.Errorf("invalid recovery cache entry")
	}
	return entry, nil
}
