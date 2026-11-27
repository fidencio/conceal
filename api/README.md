# Concealer exchange protocol

Experimental interoperability profile for the current implementation. Paths are
configured. The descriptor's `version` selects the layer artifact format.
Change incompatible fields or artifact semantics only with an
explicitly matched consumer/profile. See the [component contracts](../docs/contracts.md)
for the four input/output boundaries and [JSON Schema](concealer.schema.json)
for structural definitions. The schema does not enforce authorization or hashes.
The [runtime-facing image-service API](image-service.md) is a separate boundary.

## Transport and authorization

The node calls a configured HTTPS preparation URL, for example
`https://worker.example/prepare`. Resolution appends `/resolve` to that URL.
Terminate server TLS inside the CVM; verify its configured CA and identity.
Use the approved node client certificate and authorize repository/image access
separately. The worker must check current owner authorization for resolution,
fresh preparation, recovery, and signing. Local fixture modes without these
controls are not production profiles.

Send JSON POST bodies with `Content-Type: application/json`. Request bodies are
limited to 16 KiB for resolution and 8 MiB for preparation. SHA-256 digests are lowercase
`sha256:<64 hex>`. JSON byte strings use **standard padded base64** unless stated
otherwise. Do not follow worker redirects or downgrade to HTTP.

## Resolve

POST to `<preparation-url>/resolve`:

```json
{
  "image": "registry.example/team/model:release",
  "platform": {"os": "linux", "architecture": "amd64"}
}
```

References can syntactically contain a tag or digest. The current owner-grant
profile authorizes exact digests before registry access, so confidential clients
must pin a manifest/index digest; tag examples require a profile that permits
them and are not an authorization promise. Success is `200` with:

| Field | Meaning |
| --- | --- |
| `manifest` | Selected platform manifest digest; not necessarily the requested index digest |
| `layers` | Ordered source OCI descriptors (`mediaType`, `digest`, `size`, optional annotations) |
| `diff_ids` | Ordered uncompressed layer-tar SHA-256 digests from the verified config |
| `recovery_ids` | Ordered opaque SHA-256-shaped handles used to locate recovery records |
| `metadata` | Base64 original JSON bytes, from outermost index through selected manifest; a single manifest if there is no index |
| `config` | Base64 original OCI image-config JSON bytes |

All three layer arrays have equal, nonzero length. Hash the **original bytes**,
not reserialized JSON. Verify requested root digest, index membership, selected
manifest, config size/digest, ordered layers, and DiffIDs before registration.
Resolution checks metadata; it does not mean layer content is prepared or ready.
Current bounds are eight ancestry objects, 5 MiB aggregate ancestry/config
metadata, and an 8 MiB encoded response.

For a pinned index, pass the index ancestry to preparation as described below.

## Prepare one layer

POST to `<preparation-url>`:

```json
{
  "image": "registry.example/team/model:release",
  "manifest": "sha256:<selected manifest hex>",
  "layer": "sha256:<source layer hex>",
  "chain_id": "sha256:<cumulative chain hex>"
}
```

For an index, also send `source_indexes`, an array containing the same base64
original index bytes as `metadata`, omitting the selected manifest. The worker
checks the descendant digest chain and, for authenticated requests, the client
grant for the selected manifest and signed root. The resolve walk checks grants
on each step. The proof is also required for cached recovery from an index.

The digest placeholders above are explanatory, not literal valid digests.
`ChainID[0] = DiffID[0]`; each later ChainID is SHA-256 of the UTF-8 string
`previousChainID + " " + currentDiffID`, including both `sha256:` prefixes.
The worker pins source access to `manifest`, verifies that `layer` and
`chain_id` identify the same position, validates source digest/DiffID, prepares
and seals, then obtains an authorized descriptor signature.

Success is `200` with **the complete backing file** as body and these headers:

| Header | Encoding/content |
| --- | --- |
| `Docker-Content-Digest` | SHA-256 of the complete body, including LUKS header, ciphertext and verity tree |
| `Content-Length` | Complete backing byte length, equal to signed descriptor `size` |
| `X-Confidential-Layer` | **Unpadded base64url** of the signed-envelope JSON described below |
| `X-Confidential-Recovery` | **Unpadded base64url** of the opaque encrypted/authenticated recovery record |

The receiver must authenticate the descriptor, check its requested identity,
stream/hash the complete body, compare length/digest, and publish atomically.
Do not treat response headers or a partially downloaded file as image readiness.
An interrupted body may arrive after success headers: discard the incomplete
result. Range/lazy delivery is not part of this exchange.

## Recover or bind reusable backing

Send the same prepare request plus **both**:

| Field | Meaning |
| --- | --- |
| `backing` | Existing backing's `sha256:` digest |
| `recovery` | Standard padded base64 of the original opaque recovery-record bytes |

The node does not upload backing or plaintext. The worker authenticates recovery
metadata and checks the requested DiffID, backing and key scope. Reuse across
manifests is permitted only after resolving the new source; a different source
encoding/media type requires rechecking its content before reusing a DiffID.

Success is `204` with no body and the descriptor and digest headers above.
The new descriptor must bind the accepted existing backing to the requested
manifest/position. Keep the existing recovery record: no replacement is returned.
The receiver still needs the complete local backing and must check descriptor
and backing identity/size. Workload verification remains mandatory.

Recovery is opaque on the node. To interoperate with the reference worker's
existing records, see [recovery encoding](recovery.md). A replacement may define
another record encoding only when all recovering workers understand it; this
does not make mixed-producer recovery automatic.

## Descriptor and artifact profile

Signed envelope JSON has `payload` and `signature`, both standard padded base64.
`payload` decodes to the **exact JSON byte sequence signed**. Verify Ed25519 over:

```text
UTF8("confidential-snapshotter/layer/v1") || 0x00 || payload_bytes
```

Do not canonicalize/re-encode the payload before verification. The authority
rejects unknown descriptor and verity fields. Obtain the trusted
Ed25519 public key out of band (the reference configuration uses PKIX PEM).
The worker-authority signature and the publisher's OCI signature are distinct.

| Payload field | Meaning |
| --- | --- |
| `version` | `1` |
| `manifest`, `config` | Selected source manifest and original config digests |
| `layer`, `diff_id`, `chain_id` | Source blob, uncompressed tar and cumulative chain digests |
| `index`, `count` | Zero-based layer position and total count; `0 <= index < count` |
| `blob`, `size` | Complete encrypted backing digest and byte size |
| `key_ref` | `kbs:///<repository-generation>/confidential-layer/<DiffID hex>` in the current production profile |
| `verity.data_blocks` | Number of 4096-byte blocks in the LUKS-backed data region |
| `verity.root`, `verity.salt` | SHA-256 root and salt as 64 hex characters, without `sha256:` |
| `erofs_verity` | The same three fields describe the plaintext EROFS data region, with the superblock at `data_blocks * 4096`. |

The host backing is a LUKS2 header and ciphertext followed by an outer verity
tree. Outer verity uses format 1, SHA-256, 4096-byte data/hash blocks, no
superblock, and hash offset `verity.data_blocks * 4096`. `size` includes the
outer tree, is a multiple of 4096, and exceeds the data-region length.

The decrypted payload uses containerd's regular EROFS dm-verity layout.
The EROFS bytes come first, followed by a verity superblock padded to
4096 bytes and the hash tree.
It uses format 1, SHA-256 and 4096-byte data/hash blocks. The corresponding
containerd `.dmverity` sidecar would contain the inner root and the byte offset
of the **superblock**. Conceal carries those values in the signed descriptor.
The PodVM opens outer verity, unlocks LUKS read-only, opens inner verity, and
mounts EROFS from the inner mapping. The broker supplies the 32-byte LUKS unlock
secret to the authorized guest. The runtime preserves OCI layer order and
whiteouts. Independent preparations can produce different ciphertext and roots.

See [containerd format alignment](../docs/erofs-format.md) for the compatibility
boundary and deployment checks.

## Errors and liveness

The current worker emits plain-text error bodies; do not parse their wording.

| HTTP status | Current meaning |
| --- | --- |
| `400` | Undecodable/oversized request; some semantic validation failures currently map to `502` |
| `403` | Caller denied or worker authorization revoked |
| `405` | Unsupported method |
| `503` | Resolution/preparation capacity or queue wait exhausted |
| `502` | Resolution, source policy, preparation or recovery failure |
| `500` | Signing, recovery-record creation, or local response-file failure |

`GET /healthz` returns `204`; it is process liveness, not proof of attestation,
current authorization, registry reachability, scratch capacity, or readiness to
prepare a particular image. Use bounded retries; never fall back to accepting
unsigned descriptors, different images, or plaintext backing on an error.

## Interoperability fixtures

[examples/](examples/) contains structural request/response examples and a
signed descriptor vector. Its public key is **test-only** and authenticates no
real backing file. The reference Go test verifies the signature over the exact
payload file. This tests the encoding contract, not image conversion, resource
authorization, CVM isolation, or backing integrity.
