// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const cosignPayloadType = "application/vnd.dev.cosign.simplesigning.v1+json"
const cosignSignatureAnnotation = "dev.cosignproject.cosign/signature"

var publisherKeyResource = regexp.MustCompile(`^kbs:///[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

// This deliberately implements only the public-key Cosign subset documented in
// source-signatures.md. Unknown policy requirements/fields never weaken a rule.
type sourceRequirement struct {
	Type           string                `json:"type"`
	KeyPath        string                `json:"keyPath,omitempty"`
	KeyData        string                `json:"keyData,omitempty"`
	SignedIdentity *sourceSignedIdentity `json:"signedIdentity,omitempty"`
}

type sourceSignedIdentity struct {
	Type             string `json:"type"`
	DockerRepository string `json:"dockerRepository,omitempty"`
}

type sourcePolicy struct {
	Default    []sourceRequirement                       `json:"default"`
	Transports map[string]map[string][]sourceRequirement `json:"transports,omitempty"`
}

// Reject duplicate keys as well as unknown fields: encoding/json otherwise
// accepts ambiguous security policy and critical signature claims, last wins.
func strictSourceJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return fmt.Errorf("JSON nesting exceeds the limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			keys := map[string]bool{}
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				key = strings.ToLower(key)
				if !ok || keys[key] {
					return fmt.Errorf("duplicate or invalid JSON key")
				}
				keys[key] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		case json.Delim('['):
			for decoder.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		}
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func readSourceFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("source trust file exceeds the size limit")
	}
	return raw, nil
}

func sourcePolicyRequirements(ref reference.Named) ([]sourceRequirement, error) {
	path := "/etc/containers/policy.json"
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		config, _ = os.UserConfigDir()
	}
	if config != "" {
		candidate := filepath.Join(config, "containers", "policy.json")
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	raw, err := readSourceFile(path, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read source image policy: %w", err)
	}
	var policy sourcePolicy
	if err := strictSourceJSON(raw, &policy); err != nil {
		return nil, fmt.Errorf("invalid source image policy: %w", err)
	}
	sets := [][]sourceRequirement{policy.Default}
	for transport, scopes := range policy.Transports {
		if transport != "docker" {
			return nil, fmt.Errorf("unsupported source policy transport")
		}
		for scope, requirements := range scopes {
			// No wildcard fallback that could silently skip a more restrictive rule.
			if strings.ContainsAny(scope, "*?#") {
				return nil, fmt.Errorf("unsupported source policy scope")
			}
			if scope != "" && scope != reference.Domain(ref) {
				parsed, err := reference.ParseNormalizedNamed(scope)
				if err != nil {
					return nil, fmt.Errorf("invalid source policy scope")
				}
				if _, tagged := parsed.(reference.Tagged); tagged {
					return nil, fmt.Errorf("tag-scoped source policies are unsupported; pin a digest or repository")
				}
			}
			sets = append(sets, requirements)
		}
	}
	for _, requirements := range sets {
		if len(requirements) == 0 || len(requirements) > 16 {
			return nil, fmt.Errorf("invalid source policy requirement count")
		}
		for _, req := range requirements {
			switch req.Type {
			case "reject", "insecureAcceptAnything":
				if req.KeyPath != "" || req.KeyData != "" || req.SignedIdentity != nil {
					return nil, fmt.Errorf("invalid source policy requirement")
				}
			case "sigstoreSigned":
				if (req.KeyPath == "") == (req.KeyData == "") ||
					(req.KeyPath != "" && !filepath.IsAbs(req.KeyPath) && !publisherKeyResource.MatchString(req.KeyPath)) {
					return nil, fmt.Errorf("source signature policy requires exactly one public key")
				}
				if id := req.SignedIdentity; id != nil {
					switch id.Type {
					case "matchRepository", "matchRepoDigestOrExact":
						if id.DockerRepository != "" {
							return nil, fmt.Errorf("invalid source signed identity")
						}
					case "exactRepository":
						parsed, err := reference.ParseNormalizedNamed(id.DockerRepository)
						if err != nil || parsed.Name() != id.DockerRepository || !reference.IsNameOnly(parsed) {
							return nil, fmt.Errorf("invalid source signed repository")
						}
					default:
						return nil, fmt.Errorf("unsupported source signed identity")
					}
				}
			default:
				return nil, fmt.Errorf("unsupported source signature policy requirement")
			}
		}
	}
	for scope := ref.String(); ; {
		if requirements, ok := policy.Transports["docker"][scope]; ok {
			return requirements, nil
		}
		if scope == "" {
			break
		}
		if scope == ref.String() && scope != ref.Name() {
			scope = ref.Name()
		} else if i := strings.LastIndexByte(scope, '/'); i >= 0 {
			scope = scope[:i]
		} else {
			scope = ""
		}
	}
	return policy.Default, nil
}

func (w *worker) sourcePublicKey(ctx context.Context, req sourceRequirement) (*ecdsa.PublicKey, error) {
	var raw []byte
	var err error
	switch {
	case publisherKeyResource.MatchString(req.KeyPath):
		if w.cdhConfig == "" {
			return nil, fmt.Errorf("a Trustee publisher key requires guest CDH configuration")
		}
		if err := w.authorizeOwner(ctx); err != nil {
			return nil, err
		}
		raw, err = w.trusteeResource(ctx, req.KeyPath)
	case filepath.IsAbs(req.KeyPath):
		raw, err = readSourceFile(req.KeyPath, 16<<10)
	case req.KeyPath == "" && len(req.KeyData) <= 24<<10:
		raw, err = base64.StdEncoding.Strict().DecodeString(req.KeyData)
	default:
		return nil, fmt.Errorf("invalid source publisher key configuration")
	}
	if err != nil {
		return nil, fmt.Errorf("read source publisher public key: %w", err)
	}
	if len(raw) > 16<<10 {
		return nil, fmt.Errorf("source public key exceeds the size limit")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("source publisher key must be one PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid source publisher public key")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("source publisher key must use Cosign ECDSA P-256")
	}
	return key, nil
}

func (w *worker) verifySourcePolicy(ctx context.Context, ref reference.Named, authfile string, ancestry ...[]byte) error {
	canonical, ok := ref.(reference.Canonical)
	if !ok || !validWorkerDigest(canonical.Digest()) {
		return fmt.Errorf("source signature verification requires a SHA-256 manifest digest")
	}
	signed, err := sourceSignatureSubject(canonical.Digest(), ancestry)
	if err != nil {
		return err
	}
	subject, err := reference.WithDigest(reference.TrimNamed(ref), signed)
	if err != nil {
		return err
	}
	// Honor every policy scope along a signed index chain, including an
	// explicit rejection of an ancestor. A node cannot bypass the root's
	// source policy by requesting its platform manifest directly with a proof.
	var requirements []sourceRequirement
	for _, raw := range ancestry {
		ancestor, err := reference.WithDigest(reference.TrimNamed(ref), digest.FromBytes(raw))
		if err != nil {
			return err
		}
		rules, err := sourcePolicyRequirements(ancestor)
		if err != nil {
			return err
		}
		requirements = append(requirements, rules...)
	}
	rules, err := sourcePolicyRequirements(ref)
	if err != nil {
		return err
	}
	requirements = append(requirements, rules...)
	var signatures []sourceSignature
	for _, req := range requirements {
		switch req.Type {
		case "insecureAcceptAnything":
			continue
		case "reject":
			return fmt.Errorf("source image rejected by policy")
		}
		key, err := w.sourcePublicKey(ctx, req)
		if err != nil {
			return err
		}
		if signatures == nil {
			signatures, err = w.sourceSignatures(ctx, subject, authfile)
			if err != nil {
				return fmt.Errorf("retrieve source image signatures: %w", err)
			}
		}
		repository := ref.Name()
		if req.SignedIdentity != nil && req.SignedIdentity.Type == "exactRepository" {
			repository = req.SignedIdentity.DockerRepository
		}
		accepted := false
		for _, sig := range signatures {
			if verifyCosignSignature(sig, key, repository, signed) == nil {
				accepted = true
				break
			}
		}
		if !accepted {
			return fmt.Errorf("source image lacks a valid signature from the required publisher for this repository and digest")
		}
	}
	return ctx.Err()
}

type sourceSignature struct{ payload, signature []byte }

func (w *worker) sourceSignatures(ctx context.Context, ref reference.Named, authfile string) ([]sourceSignature, error) {
	if err := w.authorizeOwner(ctx); err != nil {
		return nil, err
	}
	canonical := ref.(reference.Canonical)
	tag := ref.Name() + ":sha256-" + canonical.Digest().Encoded() + ".sig"
	raw, err := w.registryMetadata(ctx, tag, authfile, nil)
	if err != nil {
		return nil, err
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	if manifest.SchemaVersion != 2 || len(manifest.Layers) == 0 || len(manifest.Layers) > 32 {
		return nil, fmt.Errorf("invalid Cosign signature manifest")
	}
	var signatures []sourceSignature
	var total int64
	for _, layer := range manifest.Layers {
		if layer.MediaType != cosignPayloadType {
			continue
		}
		if layer.Size < 1 || layer.Size > 64<<10 || total+layer.Size > 1<<20 || len(layer.URLs) != 0 {
			return nil, fmt.Errorf("source signature metadata exceeds limits")
		}
		total += layer.Size
		encoded := layer.Annotations[cosignSignatureAnnotation]
		if len(encoded) > 256 {
			continue
		}
		signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(signature) == 0 {
			continue
		}
		if err := w.authorizeOwner(ctx); err != nil {
			return nil, err
		}
		payload, err := w.registryMetadata(ctx, tag, authfile, &layer)
		if err != nil {
			return nil, err
		}
		signatures = append(signatures, sourceSignature{payload, signature})
	}
	if len(signatures) == 0 {
		return nil, fmt.Errorf("no supported Cosign signatures found")
	}
	return signatures, nil
}

// A signed multi-platform index authenticates its descendants by digest. The
// untrusted node may relay the chain, but cannot change membership or the root.
func sourceSignatureSubject(target digest.Digest, ancestry [][]byte) (digest.Digest, error) {
	if len(ancestry) > 7 {
		return "", fmt.Errorf("source index proof is too deep")
	}
	total := 0
	next := target
	for i := len(ancestry) - 1; i >= 0; i-- {
		raw := ancestry[i]
		total += len(raw)
		if len(raw) > maxRegistryMetadata || total > maxResolutionMetadata {
			return "", fmt.Errorf("source index proof exceeds the size limit")
		}
		var index ocispec.Index
		if err := json.Unmarshal(raw, &index); err != nil || index.SchemaVersion != 2 || len(index.Manifests) == 0 || len(index.Manifests) > 1024 {
			return "", fmt.Errorf("invalid source index proof")
		}
		found := false
		for _, desc := range index.Manifests {
			if desc.Digest == next && len(desc.URLs) == 0 {
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("source index does not authenticate requested manifest")
		}
		next = digest.FromBytes(raw)
	}
	return next, nil
}

func verifyCosignSignature(sig sourceSignature, key *ecdsa.PublicKey, repository string, expected digest.Digest) error {
	sum := sha256.Sum256(sig.payload)
	if !ecdsa.VerifyASN1(key, sum[:], sig.signature) {
		return fmt.Errorf("invalid source publisher signature")
	}
	var payload struct {
		Critical struct {
			Type     string `json:"type"`
			Identity struct {
				Reference string `json:"docker-reference"`
			} `json:"identity"`
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
		Optional json.RawMessage `json:"optional"`
	}
	if err := strictSourceJSON(sig.payload, &payload); err != nil {
		return err
	}
	ref, err := reference.ParseDockerRef(payload.Critical.Identity.Reference)
	if err != nil || ref.Name() != repository || payload.Critical.Type != "cosign container image signature" || payload.Critical.Image.Digest != expected.String() {
		return fmt.Errorf("source publisher signature identity mismatch")
	}
	return nil
}
