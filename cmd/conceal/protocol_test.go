// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	docker "github.com/distribution/reference"
)

// Keep the public interoperability vector consumable without the producer's
// Go serializer, private keys, live registry, or an attestation service.
func TestPublicProtocolExamples(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "api", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var request layerRequest
	if err := json.Unmarshal(read("prepare-request.json"), &request); err != nil {
		t.Fatal(err)
	}
	var resolved imageResolution
	if err := json.Unmarshal(read("resolution.json"), &resolved); err != nil {
		t.Fatal(err)
	}
	ref, err := docker.ParseDockerRef(request.Image)
	if err != nil {
		t.Fatal(err)
	}
	_, manifest, err := registrationMetadata(ref, resolved)
	if err != nil {
		t.Fatalf("public metadata example cannot be registered: %v", err)
	}
	public, err := decodeVerifierKey(read("descriptor-public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	raw := read("descriptor-envelope.json")
	descriptor, err := decodeLayer(raw, public)
	if err != nil {
		t.Fatalf("public descriptor vector does not verify: %v", err)
	}
	if descriptor.Manifest != request.Manifest || descriptor.Layer != request.Layer ||
		descriptor.ChainID != request.ChainID || descriptor.Config != manifest.Config.Digest ||
		descriptor.DiffID != resolved.DiffIDs[0] || descriptor.Count != len(manifest.Layers) {
		t.Fatal("public request, resolution, and descriptor examples disagree")
	}
	var envelope signedLayer
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(envelope.Payload, read("descriptor-payload.json")) {
		t.Fatal("public payload file differs from the signed bytes")
	}
	// Harmless JSON whitespace still changes the signed byte string.
	envelope.Payload = append(envelope.Payload, '\n')
	changed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeLayer(changed, public); err == nil {
		t.Fatal("descriptor verified after its signed payload bytes changed")
	}
}
