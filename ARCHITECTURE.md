# Conceal architecture

Conceal prepares OCI images during CRI `PullImage` and caches sealed EROFS
layers on the node. Concealer runs the preparation worker in a dedicated
confidential VM. Workload VMs verify and mount the prepared layers at startup.

## Integration scope

The examples and diagrams show the tested integration with Kata Containers
and Confidential Containers (CoCo). Trustee is the key broker, CoCo
guest-components provides the Attestation Agent and Confidential Data Hub
(CDH). In the Trustee-only profile, the owner-operated KBS also authorizes
worker requests, issues worker certificates, and signs layer descriptors.

The architecture leaves room for other runtimes, key brokers, and worker
authorities. A runtime integration must verify the ordered layer descriptors
and mount authorized backing inside the workload guest. A key broker must
bind scoped resource release to the attested identity, and a worker authority
must enforce current authorization and keep descriptor signing keys off the
node. Other integrations require compatible implementations and their own
validation. The [Trustee-only profile](#trustee-first-worker-authorization)
and the Vault-backed profile were validated on TDX. The chart
also supports OpenBao through its Transit and PKI APIs, which passed the
Linux worker fixture.

## Runtime integration paths

Conceal is a confidential snapshotter for containerd. Its proxy snapshotter
and CRI image-service wrapper prepare and register images for containerd.
The detailed flow and diagram below describe that path.

An experimental [CRI-O integration](docs/crio.md) exposes the same Concealer preparation
and sealed-storage machinery through a private Unix API. The matching CRI-O
adapter selects it per runtime handler for pull, readiness, inventory, and
removal. Container creation obtains local sealed lower and private-upper mounts
and passes them to the Kata shim through the existing Task API. No containerd
daemon is involved; the service reuses containerd's snapshot metadata library.

CRI-O still allocates its native container metadata and an empty placeholder
writable layer. Image contents stay in sealed backing. The retained infra task
uses the CoCo pause bundle inside the guest, with explicit guest-policy
permission. This path requires neither shared filesystems nor Sandbox API
lifecycle changes. Both integrations use the same signed descriptors and guest
verification, and have the same preparation and workload trust boundaries.

## Components and deployment

| Component | Responsibility |
| --- | --- |
| Conceal on the node | The CRI image wrapper routes image requests, verifies worker responses, and registers OCI metadata with containerd. The snapshotter stores sealed layers and supplies the workload VM with backing devices. |
| Concealer | A DaemonSet pod runs QEMU under the native container runtime and forwards node-loopback traffic into the guest. The guest runs systemd, the attestation agent, and the HTTPS worker. |
| Kata Containers | Runs workload VMs. The guest verifies the ordered layer set, unlocks approved layers, and adds a private writable upper. |
| Key broker and worker authority | The broker verifies evidence and releases scoped resources. The worker authority checks current authorization, signs layer descriptors, and issues short-lived worker TLS certificates. |

Each node can run one Concealer worker alongside Kata workload VMs.
Concealer requests one `conceal.io/worker-slot`, which NFD advertises with
capacity one on eligible nodes. Helm creates a Concealer RuntimeClass
that uses the existing native `runc` handler by default. Admission
requires the slot and the default scheduler for pods using that class.
The launcher hands a lock on
`/var/lib/concealer-worker.lock` to its QEMU process, which holds it until
exit. Kata VMs use their own RuntimeClasses and never open this file.

Each Concealer VM also consumes one hardware slot from the pool it shares
with Kata, either `tdx.intel.com/keys` or `sev-snp.amd.com/esids`. The host
device plugin supplies `/dev/kvm` and, for SNP, `/dev/sev` in one
allocation. TDX routes quote requests through the host QGS socket. The guest starts
HTTPS after it has protected scratch, a recovery key, and a TLS identity.
Native image routing has no dependency on Concealer readiness.
[Deployment and device access](concealer/daemonset/README.md#capacity-and-device-access)

### Integration requirements

| Component | Requirement for the CoCo integration |
| --- | --- |
| Kata Containers | Runtime-rs passes the confidential snapshot backing devices to the guest. The agent verifies the descriptors and mounts the guest root filesystem. Both changes are part of the Kata integration. |
| Trustee | The Trustee-only profile requires the `concealer-worker` KBS plugin. Repositories that derive layer keys also require KBS derivation support. Pre-provisioned layer keys use the existing resource API. |
| CoCo guest-components | Package compatible Attestation Agent and CDH builds with KBS and the selected TEE support. This integration uses their existing APIs. |
| containerd and kubelet | Use stock containerd 2.3.7 with the Conceal snapshotter configured for the workload handler. Point kubelet at the separate CRI image endpoint and enable RuntimeClass-aware image requests. |
| Kata Deploy, KRAB, and NFD | Use the same KeyID or ESID resource name for Concealer and Kata so Kubernetes accounts for both against one hardware pool. |

## Lower and upper layers

OverlayFS combines two kinds of storage into the root filesystem the
container sees:

- **Lower layers** are the read-only contents of the published OCI image.
  Conceal prepares one sealed EROFS filesystem per image layer. Authorized
  containers on the same node can mount the same backing files.
- **The upper layer** is a separate writable filesystem for one container.
  It holds new files and changes to existing files. When a container edits a
  file from a lower layer, OverlayFS copies the file to the upper before
  applying the change. Deleting a lower-layer file records a *whiteout* in the
  upper, which hides the file from that container. The shared bytes stay intact.

## Full diagram

The diagram covers CRI routing and workload start, preparation and artifact
handoff, trust boundaries, and the attestation and resource exchange.

[![Conceal architecture. Four panels show the complete CRI flow, the preparation VM, the host trust boundary, and the Trustee exchange.](docs/architecture.svg)](docs/architecture.svg)

## Prepare the image

1. **Route the request.** Kubelet sends `PullImage` to the node-local CRI image
   wrapper. The wrapper looks up the snapshotter configured for the RuntimeClass
   handler in containerd. Pulls for `conceal` use the preparation VM. Pulls for
   other snapshotters go to containerd.
2. **Resolve and verify the source.** The wrapper authenticates to Concealer
   with a TLS client certificate. The worker checks the caller's measured
   image grants and checks its current authorization before registry access.
   It resolves the OCI index, selected manifest, and image config over verified
   TLS, fetches missing layers individually, and checks their digests and
   uncompressed DiffIDs. CDH can fetch private registry credentials and unwrap
   encrypted source layers inside the guest.
3. **Convert, seal, and publish.** The worker converts each missing layer to
   EROFS on authenticated encrypted scratch. It always seals the EROFS image
   in LUKS, regardless of source encryption. It computes dm-verity over the
   sealed lower. The worker authority signs a descriptor that binds the source
   image, layer order, backing digest and size, verity parameters, and key URI. The
   wrapper receives ciphertext, signed descriptors, verified OCI metadata,
   and encrypted recovery records over HTTPS.
4. **Register locally.** The wrapper publishes the sealed files, commits the
   snapshot chain, and registers the original OCI manifest and config in
   containerd. Concealer fetches source layers for the confidential path.
   `PullImage` succeeds once the local artifacts and metadata are ready.

## Start the workload

With containerd 2.3.7 and Kata Containers runtime-rs, CRI `CreateContainer` resolves the
prepared image locally and records the container. During CRI `StartContainer`,
the shim creates the task and invokes the Kata Containers guest `CreateContainerRequest`.
The guest verifies the descriptors and ordered layer set, constructs dm-verity
over the sealed lower, and then unlocks LUKS read-only to mount EROFS. OverlayFS
adds a private non-swappable guest-memory upper. A missing or invalid lower fails locally.
The key broker may still be needed at startup to release destination keys.

Native and confidential image readiness are evaluated separately, even when
the two paths share an image record in containerd. The native path requires a
snapshot in the selected runtime's snapshotter or complete OCI content locally.
The confidential path requires
the sealed snapshots and verified descriptors. The wrapper forwards image
inventory, filesystem information, and removal to containerd.

## Scratch and sealed storage

The preparation VM uses dm-integrity and dm-crypt directly for disposable
scratch. Each boot generates a fresh key and keeps integrity tags and IVs in
guest memory. The VM recreates scratch on boot.

The shared EROFS lowers use LUKS2. The signed descriptor authenticates the
dm-verity root for the sealed lower, covering its LUKS header and ciphertext.
That backing can stay on the node across preparation VM replacement.

Kata Containers mounts a private `tmpfs` upper with `noswap` for each container.
It does not attach or format the snapshotter upper backing file. Writes consume
guest RAM and are discarded on teardown; no persistent upper is provided.
Reclaiming cached sealed lowers after their final reference is released
requires separate cache garbage collection.

## Reuse sealed layers

The cache is scoped to the owner-approved sharing domain, key generation,
and layer format. When another manifest refers to the same verified DiffID,
the worker can reuse the sealed backing and sign a descriptor for the new
manifest. If the source layer uses a different compression encoding, the
worker fetches and verifies it before reusing the backing.

The node holds each layer's signed recovery descriptor in an authenticated,
encrypted record. A replacement worker can reopen it with the same recovery
key and repository. The recovery key is independent of the descriptor signing
key. Reusing a layer for a new manifest goes through worker authorization and
requires a newly signed descriptor. A digest-pinned image already staged and
verified on the node can satisfy `PullImage` locally while the registry and
Concealer are offline. Workload startup can still require key release.

## What stays on the node

Both snapshotters can keep EROFS layers on the node for reuse. In a standard
containerd EROFS deployment, a host administrator can read the layer contents.
Conceal publishes EROFS inside encrypted backing and releases the keys to
authorized confidential guests. [containerd EROFS snapshotter](https://github.com/containerd/containerd/blob/v2.3.7/docs/snapshotters/erofs.md)

| Node-visible data | Built-in containerd EROFS snapshotter | Conceal with Kata Containers |
| --- | --- | --- |
| Read-only layers | Committed snapshots are ordinary EROFS files. The host can inspect their contents even when the runtime passes them through to a guest. | The host stores shared LUKS2 ciphertext and dm-verity data. The workload guest verifies the signed layer descriptor and unlocks the backing after authorized key release. |
| Writable changes | The host stores OverlayFS upper data. The upper can be directory-backed or use a block device, depending on configuration. | The guest keeps the writable upper in private `tmpfs` with `noswap`. The snapshotter currently retains a sparse upper placeholder for cache discovery and lifecycle bookkeeping; it is not attached or used to store workload writes. |
| Original OCI content | The normal pull path stores the manifest, image config, and source layer blobs in containerd’s content store, subject to pull settings and garbage collection. | The Conceal pull registers the original manifest and image config in containerd. Concealer fetches source layer blobs inside the preparation VM and publishes sealed backing to the node cache. A separate native pull can still store the original layer blobs. |
| Metadata and access patterns | The host can see image and layer identities, the snapshot chain, backing sizes, and access patterns. | The host can still see image and layer identities, backing sizes, access patterns, signed descriptors, and encrypted recovery records. |

Optional fs-verity or dm-verity in the built-in snapshotter provides integrity
verification. The EROFS filesystem and verity data leave the layer contents
readable. Conceal’s confidentiality also depends on the owner restricting
the node’s direct access to unencrypted copies in the registry.

## Trust boundaries and key release

The host sees the original OCI manifest and config, image and layer identifiers,
signed descriptors, sealed lowers, verity data, encrypted recovery records, and
access patterns. Source plaintext, usable keys, and authenticated scratch
metadata belong inside the trusted guests. For ordinary, unencrypted OCI
sources, confidentiality from the host also depends on restricting the host's
direct access to the source registry.

In the tested CoCo integration, the preparation VM uses the Attestation
Agent and CDH to request source credentials, decryption material, and a
separate recovery key. The workload VM requests its authorized destination
keys. Both guests use compatible CoCo guest-components builds with the
existing Attestation Agent and CDH APIs.
With the Trustee derivation extension, the key broker derives a destination
key from the configured repository generation and the plaintext DiffID after
authorizing the request. Both guests use the same destination key URI, and
the derivation root stays with the broker.

The worker generates its TLS private key in the guest and sends a CSR to
its worker authority. The authority keeps the Ed25519 descriptor signing key.
The Vault and OpenBao profiles obtain their authority credential through CDH
and use Transit and PKI for signing and certificate issuance. The Trustee-only
profile uses an attested KBS session. Locally staged images and keys already
released to workload guests have their own lifecycle and authorization policies.

## Trustee-first worker authorization

This CoCo profile uses Trustee for both attested resource release
and worker authorization. Select it with `workerAuthority.trustee`
in the [Helm chart](concealer/daemonset/README.md#use-trustee-as-the-worker-authority).
This profile requires the `concealer-worker` KBS plugin. Fresh layer
preparation and live policy revocation were validated on TDX.

Concealer presents its attested identity to KBS for three operations. KBS
evaluates the current `allow_concealer_worker` rule on every call. Each grant binds the
operation and sharing domain to the approved worker measurements and role.
Use a common worker-identity rule across all three operations so revoking
that identity also blocks signing and renewal. Workload identities have
separate grants for layer-key retrieval.

| Operation | Behavior |
| --- | --- |
| Authorize a worker request | Check current policy before serving image resolution, fresh layer preparation, or cached layer recovery. Deny the operation if the decision is unavailable or negative. The worker also checks the node client's TLS identity and measured image grants. |
| Sign a layer descriptor | Accept the descriptor in an authenticated POST body. Validate its format and confirm its layer-key URI belongs to the authorized sharing domain. Sign the existing domain-separated Ed25519 payload with the domain's key and return only the signature. Check current policy again when signing. |
| Issue a worker certificate | Accept a CSR signed by a guest-generated key in an authenticated POST body. Use the configured worker certificate profile for subject, SANs, and server authentication. The certificate expires ten minutes after issuance and its validity starts ten seconds before issuance to accommodate guest clock skew. Return only the certificate and chain. |

Run the worker plugin in the owner-operated KBS process. Keep descriptor
and CA signing keys separate and reachable only by Trustee. The plugin
uses owner-mounted key files. KBS remains responsible
for authorizing operations, and the guest connects to KBS for signing and
enrollment. Verify the KBS TLS identity, use the attested KBS channel, and
encrypt operation responses to the attested guest. Keep the separate
recovery key under the existing scoped resource policy.

Revoking the worker's KBS policy grant denies its next operation even if the
guest still holds an attestation session, a valid TLS certificate, or an
open TLS connection. The worker does not cache an allow decision. An operation
already authorized may be in flight. Descriptor signing has its own live
authorization check before publication. Fully staged local pulls and keys
previously released to workloads retain their separate policies.

When validating a deployment, also exercise denial for changed measurements
and workload identities, denial of direct signing and certificate renewal
after revocation, and descriptor verification inside a workload guest.

## Validation status

The local smoke tests exercise storage integrity, CRI routing, and offline
readiness with fixtures. A separate TDX kubeadm run verified that a Kata
workload reads sealed lowers and uses a private writable upper, with native
overlayfs fallback and confidential workload startup after the fixture
registry went offline.

TDX validation confirmed device allocation under stock `runc` and
consumption of one hardware KeyID. The Vault profile passed
changed-measurement denial and live credential revocation. The Trustee-only
profile passed denial before enrollment, fresh layer signature verification
after enrollment, and denial of resolution, preparation, and cached recovery
after policy revocation on the original TLS connection.

Lima Kubernetes verified the singleton admission policy, and a local QEMU
run verified that killing QEMU releases the lock. Remaining hardware coverage
includes SNP, SELinux enforcing, node reboot recovery, running Concealer and
Kata against the shared KeyID budget, and a combined Kata workload run with
the Trustee-only worker. The hostile-host contract also depends on
owner-approved workload guest measurements and policy.
See the [threat model](docs/threat-model.md) and
[worker network design](docs/worker-network.md) for security requirements
and the [Concealer deployment guide](concealer/daemonset/README.md) for
deployment and hardware verification.
