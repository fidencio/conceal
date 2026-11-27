// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/containers/ocicrypt/blockcipher"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestEncryptedSourceLayer(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("test uses a guest CDH shell fixture")
	}
	root := t.TempDir()
	payload := make([]byte, 8192)
	_, err := rand.Read(payload)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := blockcipher.NewLayerBlockCipherHandler()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, finish, err := handler.Encrypt(bytes.NewReader(payload), blockcipher.AES256CTR)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := io.ReadAll(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := finish()
	if err != nil {
		t.Fatal(err)
	}
	diff := digest.FromBytes(payload)
	opts.Private.Digest = diff
	private, err := json.Marshal(opts.Private)
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(opts.Public)
	if err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\n" +
		"test \"$5\" = unwrap-key && test \"$6\" = --annotation-path && " +
		"test \"$(cat \"$7\")\" = '{\"kid\":\"fixture\"}' || exit 1\n" +
		"printf '%s\\n' '" + base64.StdEncoding.EncodeToString(private) + "'\n"
	provider := filepath.Join(root, "fixture-provider")
	if err := os.WriteFile(provider, []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayer + "+encrypted",
		Digest:    digest.FromBytes(ciphertext),
		Size:      int64(len(ciphertext)),
		Annotations: map[string]string{
			sourceKeyProviderAnnotation: base64.StdEncoding.EncodeToString([]byte(`{"kid":"fixture"}`)),
			publicCipherAnnotation:      base64.StdEncoding.EncodeToString(public),
		},
	}
	w := worker{root: root, keyRepository: "fixture", cdhCommand: provider}
	var cleartext bytes.Buffer
	if err := w.verifyLayer(t.Context(), bytes.NewReader(ciphertext), desc, diff, &cleartext); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cleartext.Bytes(), payload) {
		t.Fatal("decrypted layer differs from fixture")
	}
	if err := w.verifyLayer(t.Context(), bytes.NewReader(ciphertext), desc, digest.FromString("wrong"), io.Discard); err == nil {
		t.Fatal("accepted the wrong DiffID")
	}
	ciphertext[len(ciphertext)/2] ^= 1
	// Give the altered ciphertext a valid descriptor digest. The layer
	// cipher's own authentication must still reject it.
	desc.Digest = digest.FromBytes(ciphertext)
	if err := w.verifyLayer(t.Context(), bytes.NewReader(ciphertext), desc, diff, io.Discard); err == nil {
		t.Fatal("accepted unauthenticated ciphertext")
	}
	delete(desc.Annotations, sourceKeyProviderAnnotation)
	if err := w.verifyLayer(t.Context(), bytes.NewReader(ciphertext), desc, diff, io.Discard); err == nil {
		t.Fatal("accepted an encrypted layer with no key provider annotation")
	}
}
