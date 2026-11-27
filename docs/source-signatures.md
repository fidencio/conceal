# Publisher signatures

Concealer can verify the publisher's Cosign signature inside the preparation
CVM before repacking the source image. It checks the signature over the pinned
OCI manifest or index. For a signed index it checks that the selected manifest
belongs to that index. The layer digest and DiffID checks still apply before
repacking. The worker authority signs a separate descriptor for each encrypted
artifact, linking its source identity to its own dm-verity root.

## Preparation CVM policy

Set the worker's measured `registry.policy` in the launcher settings, or
provision the policy in the approved standalone guest. The launcher writes
the policy to `/etc/containers/policy.json`. A typical policy is:

```json
{
  "default": [{"type": "reject"}],
  "transports": {
    "docker": {
      "registry.example/team/model": [{
        "type": "sigstoreSigned",
        "keyPath": "kbs:///model-v1/sig-public-key/publisher",
        "signedIdentity": {"type": "matchRepository"}
      }]
    }
  }
}
```

Store the PEM publisher public key in Trustee at
`model-v1/sig-public-key/publisher`. Grant the attested preparation identity
read access to that exact resource. Concealer retrieves it through guest CDH
when it verifies the source. It fails closed if Trustee denies the request or
returns an invalid key. For standalone provisioning pass the policy as
`policy.json` in the provisioning directory.

The guest image and measured configuration are host-visible. Keep registry
credentials, externally provisioned decryption and layer keys, and worker
recovery secrets in Trustee, with attestation-bound resource grants.
The guest generates its ephemeral private keys at runtime. Signing private
keys stay with the owner-operated signing authority. Keep sensitive policy
metadata out of the guest build inputs as well.

Absolute guest key paths and inline public keys remain available for fixtures
and deployments with explicit public trust material. Use Trustee for the
publisher key in the attested deployment.
The supported profile uses ECDSA P-256 publisher keys and Cosign Simple Signing
payloads in same-repository legacy `.sig` attachments. Keyless verification,
transparency log verification, and newer bundle formats are outside this
profile. Unsupported policies fail closed. An encrypted OCI source must be
signed over its final encrypted manifest or index.
The [CoCo signed-image guide](https://confidentialcontainers.org/docs/features/signed-images/)
shows how to produce this attachment format.

The worker checks source policy on resolution, preparation and recovery.
A complete local cache hit may skip contacting Concealer. Plan cache
invalidation when changing publisher trust if an existing cache might contain
artifacts admitted under an earlier policy. Use the same signed source and
publisher policy on both nodes. The independent encrypted artifacts may still
have different roots. See [cross-node policy](cross-node-policy.md).

## Workload PodVM verification

The optional publisher verification integration uses the CoCo image policy
verifier through a metadata-only CDH call in the workload PodVM. The guest
checks the publisher signature and matches the verified manifest, config,
ordered layer digests and DiffIDs against the worker-signed descriptors
before requesting layer keys. This needs access to the source registry for
metadata and signature attachments, including on a local cache hit. The
approved worker still performs the conversion.

Put the policy in the `confidential-rootfs.json` entry of the
[measured workload InitData](../integration/README.md#workload-initdata).
This example enables guest-side publisher verification for one image
and explicitly allows a second image without a publisher signature.
Substitute the real digests, repository, and descriptor verification key.

```json
{
  "manifests": ["sha256:<signed manifest>", "sha256:<unsigned manifest>"],
  "public_key": "<base64 of the raw 32-byte Ed25519 descriptor verification key>",
  "key_repository": "model-v1",
  "allow_builtin_pause": true,
  "publisher_images": {
    "sha256:<signed manifest>": "registry.example/team/model@sha256:<signed manifest or index>"
  },
  "unsigned_manifests": ["sha256:<unsigned manifest>"]
}
```

The map key is the selected platform manifest digest. The reference is
the original digest-pinned repository and the publisher-signed manifest
or index. Each approved manifest needs exactly one choice when this policy
is enabled. Unsigned entries are subject to Concealer's source policy and
still require worker-signature and dm-verity verification in the PodVM.
Omitting `publisher_images` and leaving
`unsigned_manifests` empty keeps the existing guest behavior. The policy
applies within each PodVM, so a node can run guests with different policies.

Set CDH's `[image]` `image_security_policy_uri` to a Trustee resource
containing the applicable `sigstoreSigned` rules. Those rules can use
`keyPath` with a `kbs:///` URI for the publisher public key. Configure
Trustee to release layer keys only to guests approved to enforce the policy
for images that require it.

Fetch the matching integration sources with
`python3 integration/get-sources.py --publisher-verification /path/to/sources`.
Regenerate guest-components protobuf bindings with
`cargo build -p protos --features build` from its source directory and
build the guest with the matching Kata agent and a CDH with Cosign support.
Attested workload validation of this integration is pending.

## Local checks

The Go signature tests exercise an upstream Cosign signature vector, a local
registry, and rejection of missing signatures, wrong keys and tampered index
proofs. To exercise repacking with publisher policy enabled, run the
[Linux smoke test](development.md#linux-smoke-test) with
`sudo env CONFIDENTIAL_LOCAL_COSIGN=1 bash out/local-smoke.sh out`.
The runner generates disposable fixture keys and legacy attachments.
