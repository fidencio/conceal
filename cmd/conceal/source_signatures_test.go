// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/distribution/reference"
	"github.com/fidencio/conceal/internal/registryaccess"
	"github.com/fidencio/conceal/internal/workeraccess"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func writeSourcePolicy(t *testing.T, requirements any) {
	t.Helper()
	path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "containers", "policy.json")
	raw, err := json.Marshal(map[string]any{"default": requirements})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func publisherRequirement(t *testing.T, key *ecdsa.PrivateKey) sourceRequirement {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sourceRequirement{Type: "sigstoreSigned", KeyData: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), SignedIdentity: &sourceSignedIdentity{Type: "matchRepository"}}
}

func cosignFixtureSignature(t *testing.T, key *ecdsa.PrivateKey, repository string, subject digest.Digest) sourceSignature {
	t.Helper()
	payload := fmt.Appendf(nil, `{"critical":{"identity":{"docker-reference":%q},"image":{"docker-manifest-digest":%q},"type":"cosign container image signature"},"optional":{"fixture":true}}`, repository, subject)
	sum := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sourceSignature{payload, signature}
}

func TestSourceSignaturesRegistryAndRecovery(t *testing.T) {
	for _, mediaType := range []string{ocispec.MediaTypeImageLayerGzip, ocispec.MediaTypeImageLayerGzip + "+encrypted"} {
		t.Run(mediaType, func(t *testing.T) { testSourceSignaturesRegistryAndRecovery(t, mediaType) })
	}
}

func testSourceSignaturesRegistryAndRecovery(t *testing.T, mediaType string) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	publisher, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongPublisher, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	diff := digest.FromString("uncompressed source")
	layer := digest.FromString("compressed source")
	config := fmt.Appendf(nil, `{"rootfs":{"type":"layers","diff_ids":[%q]}}`, diff)
	manifest := fmt.Appendf(nil, `{"schemaVersion":2,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[{"mediaType":%q,"digest":%q,"size":123}]}`, ocispec.MediaTypeImageConfig, digest.FromBytes(config), len(config), mediaType, layer)
	manifestID := digest.FromBytes(manifest)
	index := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`, ocispec.MediaTypeImageIndex, ocispec.MediaTypeImageManifest, manifestID, len(manifest))
	indexID := digest.FromBytes(index)
	manifests := map[string][]byte{manifestID.String(): manifest, indexID.String(): index, "latest": manifest}
	blobs := map[string][]byte{digest.FromBytes(config).String(): config}
	signatureRequests, sourceLayerRequests := 0, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		var raw []byte
		if _, name, ok := strings.Cut(req.URL.Path, "/manifests/"); ok {
			raw = manifests[name]
			if strings.HasSuffix(name, ".sig") {
				signatureRequests++
			}
			resp.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			if name == indexID.String() {
				resp.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
			}
		} else if _, name, ok := strings.Cut(req.URL.Path, "/blobs/"); ok {
			if name == layer.String() {
				sourceLayerRequests++
			}
			raw = blobs[name]
		}
		if raw == nil {
			http.NotFound(resp, req)
			return
		}
		resp.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		resp.Header().Set("Docker-Content-Digest", digest.FromBytes(raw).String())
		if req.Method != http.MethodHead {
			resp.Write(raw)
		}
	}))
	defer server.Close()
	authority := strings.TrimPrefix(server.URL, "https://")
	repository := authority + "/image"
	network, err := registryaccess.New(authority, registryaccess.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	defer transport.CloseIdleConnections()
	recovery, err := newRecoveryKeys(signing, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	w := &worker{registry: authority, registryNetwork: network, registryTransport: transport, recovery: recovery, signing: signing}
	req := layerRequest{Image: repository + "@" + manifestID.String(), Manifest: manifestID, Layer: layer, ChainID: diff, Backing: digest.FromString("sealed backing")}
	previous, err := signLayer(signing, layerDescriptor{Version: 1, Manifest: manifestID, Layer: layer, ChainID: diff, Blob: req.Backing, KeyRef: w.keyRef(diff), Size: 4 * verityBlockSize, preparedLayer: preparedLayer{DiffID: diff, Config: digest.FromBytes(config), Count: 1, Verity: verityInfo{DataBlocks: 3, Root: layer.Encoded(), Salt: diff.Encoded()}, EROFSVerity: verityInfo{DataBlocks: 1, Root: layer.Encoded(), Salt: diff.Encoded()}}})
	if err != nil {
		t.Fatal(err)
	}
	req.Recovery, err = recovery.seal(diff, recoveryPayload{Descriptor: previous, MediaType: mediaType})
	if err != nil {
		t.Fatal(err)
	}
	attach := func(subject digest.Digest, sig sourceSignature) {
		tag := "sha256-" + subject.Encoded() + ".sig"
		payloadID := digest.FromBytes(sig.payload)
		blobs[payloadID.String()] = sig.payload
		raw := fmt.Appendf(nil, `{"schemaVersion":2,"layers":[{"mediaType":%q,"digest":%q,"size":%d,"annotations":{%q:%q}}]}`, cosignPayloadType, payloadID, len(sig.payload), cosignSignatureAnnotation, base64.StdEncoding.EncodeToString(sig.signature))
		manifests[tag] = raw
		manifests[digest.FromBytes(raw).String()] = raw
	}
	trusted := publisherRequirement(t, publisher)
	writeSourcePolicy(t, []sourceRequirement{trusted})
	resolve := func(image string) error {
		_, err := w.resolveImage(t.Context(), imageResolveRequest{Image: image, Platform: ocispec.Platform{OS: "linux", Architecture: "amd64"}}, func(string, digest.Digest) bool { return true })
		return err
	}
	checkDenied := func(t *testing.T) {
		t.Helper()
		if err := resolve(req.Image); err == nil {
			t.Fatal("unsigned/untrusted image resolved")
		}
		for _, cached := range []bool{false, true} {
			input := req
			if !cached {
				input.Backing, input.Recovery = "", nil
			}
			if _, _, _, err := w.prepare(t.Context(), input); err == nil || !strings.Contains(err.Error(), "signature") {
				t.Fatalf("preparation/recovery bypass: %v", err)
			}
		}
		if sourceLayerRequests != 0 {
			t.Fatal("untrusted source layer downloaded")
		}
	}
	t.Run("unsigned", checkDenied)
	t.Run("wrong publisher", func(t *testing.T) {
		attach(manifestID, cosignFixtureSignature(t, wrongPublisher, repository, manifestID))
		checkDenied(t)
	})
	t.Run("wrong repository", func(t *testing.T) {
		attach(manifestID, cosignFixtureSignature(t, publisher, authority+"/other", manifestID))
		checkDenied(t)
	})
	t.Run("wrong digest", func(t *testing.T) {
		attach(manifestID, cosignFixtureSignature(t, publisher, repository, indexID))
		checkDenied(t)
	})
	t.Run("tampered signature", func(t *testing.T) {
		sig := cosignFixtureSignature(t, publisher, repository, manifestID)
		sig.signature[10] ^= 1
		attach(manifestID, sig)
		checkDenied(t)
	})
	t.Run("trusted", func(t *testing.T) {
		attach(manifestID, cosignFixtureSignature(t, publisher, repository, manifestID))
		if err := resolve(req.Image); err != nil {
			t.Fatal(err)
		}
		desc, path, _, err := w.prepare(t.Context(), req)
		if err != nil || desc.Blob != req.Backing || path != "" {
			t.Fatalf("signed image recovery: %v", err)
		}
		// Every requirement is mandatory; one valid signature cannot satisfy
		// an additional publisher key requirement.
		writeSourcePolicy(t, []sourceRequirement{trusted, publisherRequirement(t, wrongPublisher)})
		checkDenied(t)
		// Revoking publisher trust must be checked again even for recovery.
		writeSourcePolicy(t, []sourceRequirement{publisherRequirement(t, wrongPublisher)})
		checkDenied(t)
		writeSourcePolicy(t, []sourceRequirement{trusted})
	})
	t.Run("Trustee publisher key", func(t *testing.T) {
		const uri = "kbs:///domain/sig-public-key/publisher"
		helper := filepath.Join(t.TempDir(), "cdh-oneshot")
		if err := os.WriteFile(helper, []byte(`#!/bin/sh
test "$#" -eq 7 && test "$5" = get-resource && test "$6" = --resource-uri &&
    test "$7" = "$PUBLISHER_URI" && test -n "$PUBLISHER_KEY" || exit 1
printf '%s\n' "$PUBLISHER_KEY"
`), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PUBLISHER_URI", uri)
		t.Setenv("PUBLISHER_KEY", trusted.KeyData)
		w.cdhCommand, w.cdhConfig = helper, "/fixture/cdh.toml"
		defer func() {
			w.cdhCommand, w.cdhConfig = "", ""
			writeSourcePolicy(t, []sourceRequirement{trusted})
		}()
		writeSourcePolicy(t, []sourceRequirement{{Type: "sigstoreSigned", KeyPath: uri}})
		if err := resolve(req.Image); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := w.prepare(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PUBLISHER_KEY", "")
		if _, _, _, err := w.prepare(t.Context(), req); err == nil || !strings.Contains(err.Error(), "CDH did not release") {
			t.Fatalf("preparation accepted a denied publisher key: %v", err)
		}
	})
	t.Run("signed multi-platform index", func(t *testing.T) {
		delete(manifests, "sha256-"+manifestID.Encoded()+".sig")
		attach(indexID, cosignFixtureSignature(t, publisher, repository, indexID))
		if err := resolve(repository + "@" + indexID.String()); err != nil {
			t.Fatal(err)
		}
		input := req
		input.Image = repository + "@" + indexID.String()
		input.SourceIndexes = [][]byte{index}
		if _, _, _, err := w.prepare(t.Context(), input); err != nil {
			t.Fatal(err)
		}
		client, _, _ := createWorkerAuthCertificate(t, nil, nil, 1)
		clientID := fmt.Sprintf("%x", sha256.Sum256(client.RawSubjectPublicKeyInfo))
		grant := workeraccess.Grant{ClientSPKISHA256: clientID, Repository: repository, Digests: []string{manifestID.String(), indexID.String()}}
		w.access = &workeraccess.Policy{Grants: []workeraccess.Grant{grant}}
		w.preparationSlots = make(chan struct{}, 1)
		post := func() int {
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
			request.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{client}}}
			response := httptest.NewRecorder()
			w.ServeHTTP(response, request)
			return response.Code
		}
		if code := post(); code != http.StatusNoContent {
			t.Fatalf("signed index API recovery: HTTP %d", code)
		}
		w.access.Grants[0].Digests = []string{manifestID.String()}
		if code := post(); code != http.StatusForbidden {
			t.Fatalf("unapproved index: HTTP %d", code)
		}
		w.access.Grants[0].Digests = []string{indexID.String()}
		if code := post(); code != http.StatusForbidden {
			t.Fatalf("unapproved platform manifest: HTTP %d", code)
		}
		w.access = nil
		// A digest-scoped rejection on the signed root must survive the
		// node's request for a permitted platform manifest.
		rootPolicy := map[string]any{"default": []sourceRequirement{trusted}, "transports": map[string]any{"docker": map[string]any{repository + "@" + indexID.String(): []sourceRequirement{{Type: "reject"}}}}}
		rawPolicy, err := json.Marshal(rootPolicy)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "containers", "policy.json"), rawPolicy, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := w.prepare(t.Context(), input); err == nil {
			t.Fatal("rejected signed index bypassed via platform manifest")
		}
		writeSourcePolicy(t, []sourceRequirement{trusted})
		input.SourceIndexes = nil
		if _, _, _, err := w.prepare(t.Context(), input); err == nil {
			t.Fatal("missing signed-index membership accepted")
		}
		input.SourceIndexes = [][]byte{[]byte(strings.ReplaceAll(string(index), manifestID.String(), layer.String()))}
		if _, _, _, err := w.prepare(t.Context(), input); err == nil {
			t.Fatal("tampered index accepted")
		}
	})
	if signatureRequests == 0 || sourceLayerRequests != 0 {
		t.Fatal("fixture did not exercise selective signature verification")
	}
}

func TestSourceSignaturePolicyRejectOverride(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "containers", "policy.json")
	ref, _ := reference.ParseDockerRef("registry.example/image@" + digest.FromString("manifest").String())
	writeSourcePolicy(t, []map[string]string{{"type": "reject"}})
	for _, raw := range []string{
		`{"default":[]}`, `{"default":null}`, `{"default":[{"type":"signedBy"}]}`,
		`{"default":[{"type":"insecureAcceptAnything","keyData":"ignored"}]}`,
		`{"default":[{"type":"sigstoreSigned","keyData":"eA==","rekorPublicKeyData":"eA=="}]}`,
		`{"default":[{"type":"reject"}],"default":[{"type":"insecureAcceptAnything"}]}`,
		`{"default":[{"type":"reject","Type":"insecureAcceptAnything"}]}`,
		`{"default":[{"type":"reject"}],"transports":{"docker":{"*.example":[{"type":"insecureAcceptAnything"}]}}}`,
		`{"default":[{"type":"reject"}],"transports":{"docker":{"registry.example/image:latest":[{"type":"insecureAcceptAnything"}]}}}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := sourcePolicyRequirements(ref); err == nil {
			t.Fatalf("accepted unsupported or ambiguous policy: %s", raw)
		}
	}
	// An explicitly rejected repository overrides a permissive parent.
	raw := `{"default":[{"type":"reject"}],"transports":{"docker":{"registry.example":[{"type":"insecureAcceptAnything"}],"registry.example/image":[{"type":"reject"}]}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	w := &worker{}
	if err := w.verifySourcePolicy(t.Context(), ref, ""); err == nil {
		t.Fatal("repository rejection ignored")
	}
}

// The signer for this vector is the upstream Cosign v3.1.6 CLI, not this
// package's fixture signer. Only public material is retained in testdata.
func TestSourceSignatureCosignInterop(t *testing.T) {
	keyPEM, err := os.ReadFile("testdata/cosign/publisher.pub")
	if err != nil {
		t.Fatal(err)
	}
	key, err := (&worker{}).sourcePublicKey(t.Context(), sourceRequirement{KeyData: base64.StdEncoding.EncodeToString(keyPEM)})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile("testdata/cosign/payload.json")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile("testdata/cosign/payload.sig")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	subject := digest.FromString("cosign interoperability")
	sig := sourceSignature{payload, signature}
	if err := verifyCosignSignature(sig, key, "registry.example/signed", subject); err != nil {
		t.Fatal(err)
	}
	payload[len(payload)-2] ^= 1
	if err := verifyCosignSignature(sig, key, "registry.example/signed", subject); err == nil {
		t.Fatal("tampered Cosign payload accepted")
	}
}

func TestSourceSignaturePolicyFailClosed(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	dir := filepath.Join(root, "containers")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ref, _ := reference.ParseDockerRef("registry.example/image@" + digest.FromString("image").String())
	for _, raw := range []string{
		`{}`, `{"default":[]}`, `{"default":null}`,
		`{"default":[{"type":"insecureAcceptAnything","keyData":"ignored"}]}`,
		`{"default":[{"type":"insecureAcceptAnything","future-security-constraint":true}]}`,
		`{"default":[{"type":"sigstoreSigned","keyData":"invalid","rekorPublicKeyData":"required"}]}`,
		`{"default":[{"type":"sigstoreSigned","keyData":"invalid","fulcio":{}}]}`,
		`{"default":[{"type":"signedBy","keyPath":"/key"}]}`,
		`{"default":[{"type":"insecureAcceptAnything"}],"default":[{"type":"reject"}]}`,
		`{"default":[{"type":"reject","Type":"insecureAcceptAnything"}]}`,
		`{"default":[{"type":"reject"}],"transports":{"docker":{"*.example":[{"type":"insecureAcceptAnything"}]}}}`,
		`{"default":[{"type":"reject"}],"transports":{"docker":{"registry.example/image:latest":[{"type":"insecureAcceptAnything"}]}}}`,
		`{"default":[{"type":"insecureAcceptAnything"}]} {}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := sourcePolicyRequirements(ref); err == nil {
			t.Fatalf("accepted malformed/unsupported policy: %s", raw)
		}
	}
	// Specific repository rules override registry/default requirements.
	raw := `{"default":[{"type":"reject"}],"transports":{"docker":{"registry.example":[{"type":"reject"}],"registry.example/image":[{"type":"insecureAcceptAnything"}]}}}`
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&worker{}).verifySourcePolicy(t.Context(), ref, ""); err != nil {
		t.Fatal(err)
	}
}
