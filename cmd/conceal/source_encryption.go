// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/aes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/containers/ocicrypt/blockcipher"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const sourceKeyProviderAnnotation = "org.opencontainers.image.enc.keys.provider.attestation-agent"
const publicCipherAnnotation = "org.opencontainers.image.enc.pubopts"

func (w *worker) decryptSourceLayer(ctx context.Context, desc ocispec.Descriptor, ciphertext io.Reader) (io.Reader, digest.Digest, error) {
	if w.keyRepository == "" {
		return nil, "", fmt.Errorf("encrypted OCI layers require Trustee access")
	}
	var opts blockcipher.LayerBlockCipherOptions
	public, err := base64.StdEncoding.DecodeString(desc.Annotations[publicCipherAnnotation])
	if err != nil || json.Unmarshal(public, &opts.Public) != nil ||
		opts.Public.CipherType != blockcipher.AES256CTR || len(opts.Public.Hmac) != sha256.Size {
		return nil, "", fmt.Errorf("invalid OCI layer cipher options")
	}
	private, err := w.unwrapSourceLayer(ctx, desc.Annotations[sourceKeyProviderAnnotation])
	if err != nil {
		return nil, "", err
	}
	defer clear(private)
	if err := json.Unmarshal(private, &opts.Private); err != nil {
		return nil, "", fmt.Errorf("invalid unwrapped OCI layer cipher options")
	}
	defer clear(opts.Private.SymmetricKey)
	nonce, _ := opts.GetOpt("nonce")
	if len(opts.Private.SymmetricKey) != 32 || len(nonce) != aes.BlockSize || !validWorkerDigest(opts.Private.Digest) {
		return nil, "", fmt.Errorf("invalid unwrapped OCI layer key, nonce or digest")
	}
	handler, err := blockcipher.NewLayerBlockCipherHandler()
	if err != nil {
		return nil, "", err
	}
	reader, _, err := handler.Decrypt(ciphertext, opts)
	return reader, opts.Private.Digest, err
}

func (w *worker) unwrapSourceLayer(ctx context.Context, annotations string) ([]byte, error) {
	if annotations == "" {
		return nil, fmt.Errorf("encrypted OCI layer has no attestation-agent key provider annotation")
	}
	file, err := os.CreateTemp(w.root, ".source-key-annotation-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	if err := file.Close(); err != nil {
		return nil, err
	}
	for encoded := range strings.SplitSeq(annotations, ",") {
		packet, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || !json.Valid(packet) {
			continue
		}
		// cdh-oneshot accepts the decoded annotation packet and uses the
		// guest's configured KBS to unwrap the private cipher options.
		if err := os.WriteFile(file.Name(), packet, 0600); err != nil {
			return nil, err
		}
		private, err := w.cdhOutput(ctx, "unwrap-key", "--annotation-path", file.Name())
		if err == nil {
			return private, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("CDH could not unwrap any encrypted OCI layer key")
}
