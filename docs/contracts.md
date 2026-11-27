# Component contracts

This document defines the responsibilities needed to replace either component
with an independent implementation. It describes the current experimental
profile, not a stable standard or a completed security validation. See the
[Concealer wire protocol](../api/README.md) for field and byte encodings.

**Image service** means the untrusted node component adapting runtime image
requests to preparation and local cache state. **Concealer** means the approved
preparation worker inside a CVM. The snapshotter, workload guest, and owner key
broker are separate participants. A runtime adapter is needed for either
containerd or CRI-O; the worker protocol is shared.

## Image service receives

From the runtime:

- An OCI image reference (tag or digest), a runtime handler, and request context.
  The containerd adapter implements CRI v1 ImageService over a Unix socket.
  Its platform selection currently uses the node platform. The current
  owner-grant profile requires digest-pinned confidential source requests.
- CRI can also carry `AuthConfig` and sandbox metadata. These are host-visible.
  The confidential path does not forward these credentials to Concealer or use
  them to pull private sources. Native requests are forwarded to the runtime's
  ordinary image service, including its normal credential handling.
- For the CRI-O adapter, local prepared-image operations identify the image and,
  for per-container state, a container ID. See its [Unix API](crio.md#experimental-local-contract).

From configuration and Concealer:

- Runtime routing, cache/storage settings, a preparation endpoint, TLS trust and
  client identity, and an independently trusted descriptor-verification key.
- Resolved OCI metadata, encrypted backing, signed descriptors, and opaque
  recovery handles/records. These responses never confer signing authority or
  permission to release workload keys to the node.

## Image service outputs

To the runtime:

- `PullImage` success with a locally registered image ID **only after all required
  artifacts, signed descriptors, and metadata pass admission checks and the
  local snapshot chain is ready**. Failure must not publish partial readiness.
- Local status, inventory, removal results, and filesystem information.
  `ImageStatus` must not report a confidential-only image as ready for a native
  runtime. The current containerd wrapper forwards `ListImages`, `StreamImages`,
  `RemoveImage`, and `ImageFsInfo`; a catalog listing is not a readiness proof.
- containerd uses a config-digest CRI image ID; the experimental CRI-O prepared
  API uses the selected manifest's hexadecimal digest as its ID. These IDs are
  different from a tag and must not be silently interchanged.

To the cache and workload-storage integration:

- Retained encrypted backing, descriptors, recovery records, and OCI metadata.
  Fresh cache admission verifies signatures, source/config/layer ordering, backing
  length and digest. Filesystem paths and the cache database are local details,
  not part of the worker protocol.
- Per-container storage references for the matching snapshotter/Kata integration.
  These refer to encrypted backing, not a host-unlocked image filesystem.

Only a pull operation may contact Concealer for resolution, preparation, or
recovery. Status and container creation use local state and fail on missing
required backing. A completed digest-pinned pull can use its existing local
cache without the worker; a tag may need resolving again. Workload key release
is separate and may still need the broker. Cache presence is not authorization.

## Concealer receives

Over authenticated HTTPS from the image service:

- **Resolve:** an OCI reference and target platform.
- **Prepare:** source reference, selected manifest digest, source-layer digest,
  and cumulative ChainID, plus original index ancestry when applicable. The worker must derive the layer's DiffID, position,
  count, and config from verified source metadata, not trust caller assertions.
- **Recover/rebind:** the same identity tuple plus an existing encrypted-backing
  digest and an opaque authenticated recovery record. The worker must check the
  record's source identity, format, sharing scope, and generation before reuse.

From its approved guest configuration and owner services:

- Source-access policy, registry scope, resource/size limits, and tool/format
  configuration; attestation-bound authorization for source access, layer keys,
  recovery, signing, and worker certificate issuance.
- Private credentials and keys through trusted guest provisioning/broker APIs,
  not through node-supplied plaintext credentials or arbitrary node key URIs.

A source digest pins bytes; owner policy must separately authorize the image.
TLS authenticates the peer, not its right to prepare every image. Reject
unauthorized requests, unapproved registry redirects or plaintext downgrades,
invalid source digests,
unsupported media types/policies, and invalid layer/ChainID combinations.

## Concealer outputs

- **Resolution:** the selected manifest, ordered OCI layer descriptors and
  DiffIDs, opaque recovery IDs, original manifest/index ancestry, and original
  config bytes. Metadata is public to the image service in this profile.
- **Fresh preparation:** complete encrypted LUKS2 backing containing an EROFS
  layer with its own dm-verity superblock and tree, plus an outer tree covering
  the LUKS header and ciphertext. A signed descriptor binds source identity
  and layer position to that exact backing, both sets of verification parameters,
  and the key URI. The response includes an opaque encrypted recovery record.
- **Recovery:** a newly authorized signed descriptor for the accepted existing
  backing; no plaintext or new backing bytes. It must not re-sign an unverified
  node assertion or silently change the backing under an existing digest.
- **Failure:** no successful image readiness. Reject when required authorization,
  verification, key release, or signing is unavailable. A transfer can fail after
  descriptor headers are sent: the receiver must discard incomplete backing.
  Bound work and propagate cancellation and transfer failures.

Never return decrypted layer contents, registry secrets, layer/recovery keys,
attestation session keys, or signing private keys to the image service. The worker applies its configured [publisher policy](source-signatures.md) and
rejects unsupported signature requirements.

## What independent implementations must preserve

- Node admission does not replace workload-guest verification: the guest must
  authenticate descriptors, enforce owner image/resource policy, and verify
  backing blocks before using decrypted contents.
- A worker signature attests the conversion. It does not turn the converted
  filesystem into bytes directly signed by the original publisher.
- Preserve source/config/layer ordering and role separation. Stable source/key
  scope may support one policy across nodes; this remains an
  [open validation requirement](cross-node-policy.md), not a ciphertext-equality rule.
- The reference implementation uses Go, Skopeo, EROFS tools, LUKS, and Trustee;
  these languages/process arrangements are not required. Replacements must emit
  the agreed artifact/signature formats and integrate an authority trusted by
  the consumer. A different broker or artifact format needs an explicit profile.
- Recovery records are opaque to the node. Existing-worker replacement across
  implementations additionally needs compatible recovery encoding and keys;
  successful fresh preparation alone does not establish recovery interoperability.

Use the schema and public descriptor vector in [api/](../api/README.md) for basic
interoperability checks. Full conformance also requires rejected identity swaps,
tampered backing, interrupted transfers, unsupported policy, recovery, and
authorization tests. Neither a schema nor a signature vector proves CVM trust.
