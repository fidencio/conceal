# Conceal threat model

These requirements apply to any integration. The concrete examples use
the tested path with Kata Containers, CoCo guest-components, and Trustee. Other implementations must preserve the same trust boundaries
and pass equivalent tests.

## Security contract

In the production design, a privileged node operator can copy or modify every
host-visible disk and control the host software, yet cannot recover image-layer
plaintext, workload upper-layer plaintext, or usable storage keys from those
interfaces. The design protects layer contents during preparation, caching, and
use. It also requires the Kata Containers guest to reject an unauthorized image and detect
tampering with read-only layer blocks before returning those blocks to a
workload. It requires authenticated handling of writable storage against
a host that can alter blocks during use. The contract depends on hardware-backed isolation for both VMs and
on the owner controlling source access and attestation policy.

The normal-VM integration tests cover encrypted backing, descriptor
verification, and offline startup. They use fixture keys, ordinary QEMU
guests, and server-only worker TLS. Protection from a privileged host
requires the production controls described below.

## Assets and trust boundaries

| Boundary | Trusted components and data |
| --- | --- |
| Image owner and source | The owner authorizes a publisher or exact manifest, selects the sharing domain, and controls access to source layer contents. A registry that serves unencrypted layers can read those layers and is trusted with them. |
| Preparation VM | Approved confidential hardware, firmware, guest kernel and boot image, systemd, the Go setup helper, Skopeo, the conversion and sealing tools, and the worker. Source credentials, verified source plaintext, scratch keys, layer-key material, and the signing capability are confined to this boundary or the owner's trusted services. |
| Kata Containers workload VM | Approved confidential hardware, guest kernel and boot image, Kata Containers agent, guest policy, CDH, and Attestation Agent. Plaintext lowers, the writable upper, and usable keys live inside this boundary. The workload is authorized to read its own image and is responsible for what it sends outside the VM. |
| Owner's key broker (Trustee) | Attestation reference values, verified measurements, resource policy, and release of scoped credentials and keys. |
| Owner's worker authority | Live authorization, custody of the descriptor and CA signing keys, and short-lived worker certificate issuance. The Trustee-only profile puts signing and authorization in the owner’s KBS. A tested alternative uses Vault. The owner administers these services independently of the node and Kubernetes control plane. |

Assume an attacker controls the host OS, kubelet, containerd or CRI-O, the CRI
wrapper or prepared-image service, snapshotter, shim, QEMU launcher, and
Kubernetes API inputs. They can copy,
replace, replay, delay or delete disk and network data, alter attached devices
and OCI runtime requests, and launch arbitrary VMs or pods. A neighboring
pod or a compromised node credential can issue requests it has access to.
Registry content and network responses are treated as untrusted inputs until
authenticated and authorized. The CPU's confidential-computing guarantees and
the owner's trusted code, policy, and services are assumptions.

With the current image registration path, the host can see image references, digests, layer
counts and sizes, signed descriptors, timing, block access patterns, and when
artifacts are reused.
The containerd path exposes the OCI manifest and image config to the host.
The CRI-O service exposes image references, digests, and OCI config through its
local API. Keep secrets out of the OCI config and other host-visible metadata. A host that sees two
descriptors can compare their DiffIDs across sharing domains even when the
ciphertext and keys differ. This design leaves metadata
privacy, access-pattern hiding, availability against the host, and compromise
of the TEE or trusted guest code outside its guarantees. An attacker may deny
service by withholding blocks, network traffic, or CPU time. [Confidential
Containers trust model](https://confidentialcontainers.org/docs/architecture/design-overview/)

## Worker placement and availability

On a correctly administered node, NFD and Kubernetes admission limit
Concealer to one scheduled worker. Admission requires the slot for the
Concealer RuntimeClass and rejects direct node assignment at pod creation.
Only the trusted scheduler should have permission to bind these pods.
The launcher acquires a lock on a node-local file before it starts QEMU.
QEMU retains that lock until exit, so force-deleting the pod object cannot
start a second Concealer VM while the first VM still runs.

Kata workload VMs use their own RuntimeClasses and do not open the
Concealer lock file or request its scheduling slot. They share the
underlying TDX KeyID or SNP ESID pool with Concealer. The worker holds
one hardware slot while running. A privileged host can bypass the
scheduler or launch QEMU without the lock. Duplicate or replacement VMs
still need approved attestation and scoped key release to obtain secrets.
[One worker per node](../concealer/daemonset/README.md#one-worker-per-node)

The device plugin can register and allocate devices through kubelet's Unix
socket. Its DaemonSet mounts the kubelet plugin directory writable and
the selected character devices read-only. Keep that DaemonSet under node
administrator control. If cluster tenants can create arbitrary Pods,
restrict requests for `conceal.io/kvm` through admission to control which
Pods can receive the devices.

## Hiding source image identity

For workloads that require image identity to be confidential, the host-facing
image reference must be an owner-assigned opaque alias. A digest, an encoded
registry path, or a reversible tag still identifies the image. Resolve the
mapping from alias to pinned source image inside the preparation VM using
owner-authorized metadata. Restrict the host's registry access to what it
needs for ordinary, host-readable images. Keep private source credentials
inside the preparation VM.

During `PullImage`, register a locally generated OCI image with containerd
under the alias. Its manifest and config are synthetic. Its layer identities
represent opaque handles scoped to the sharing domain and generation.
Containerd may use the synthetic config and snapshot chain for bookkeeping.
The source manifest, source config, DiffIDs, key references, and verity
parameters belong in authenticated, encrypted metadata that the workload
guest can open. A signed envelope must bind the alias and ordered backing
artifacts to the authorized source manifest and its config. The worker
already publishes encrypted per-layer recovery records so a replacement can
reuse the backing for another image in the same domain. The metadata privacy
redesign must also make the per-image descriptors opaque. Authenticate the
recovery record before binding it to a new manifest, and authorize its signer
and generation against current policy.

Assemble and authorize the final workload configuration inside Kata Containers. The
guest must check the verified source identity and storage mode against the
specific container's policy before mounting or releasing layer keys. The
synthetic config provides only the public defaults that containerd requires.
Supply private image defaults to Kata Containers in the encrypted envelope. If the
workload spec also needs to be private, carry it in a protected input and
check it inside the guest. Attested Init-Data can carry an opaque reference,
expected digest of the encrypted input, or other public policy data.
Plaintext Init-Data is visible to the host.
[OCI image config](https://github.com/opencontainers/image-spec/blob/main/config.md)
· [Trustee Init-Data specification](https://github.com/confidential-containers/trustee/blob/main/kbs/docs/initdata.md)

Commit image readiness only after every encrypted layer and its authenticated
metadata are available. A miss at container creation fails locally.
Registry access, conversion, and recovery from worker replacement belong in
`PullImage`. A storage-domain handle hides the source DiffID but exposes
equality within that domain. The host also sees ciphertext sizes, access
patterns, and when the same alias is used. If those signals are sensitive,
evaluate padding or reduced sharing as separate requirements. Public pod
names, labels, arguments, and logs can identify a model even after image
metadata is hidden.

## Follow a pull through the trust boundaries

1. **Prepare in the worker.** The node wrapper calls its node-local worker
   during CRI `PullImage`. The DaemonSet launcher and QEMU forward TCP. The
   preparation VM terminates TLS and applies image authorization on both cold
   and warm requests. It verifies the approved manifest, config, compressed
   layer digests, and uncompressed DiffIDs. Digests pin bytes. The owner still
   needs to authorize the source identity or exact manifest before the worker
   signs anything. A registry allowlist by itself gives every repository on
   that host the same authorization.
2. **Publish ciphertext.** The worker converts verified bytes to EROFS, seals
   each lower, and signs descriptors binding the manifest and config to the
   ordered OCI layers, ciphertext digest and size, verity parameters, and key
   reference. The wrapper verifies the download before publishing it to the
   node cache. This protects cache admission on a correctly running node. The
   workload VM independently verifies what a compromised node supplies.
3. **Register metadata.** The worker returns the original OCI manifest,
   selected index ancestry, and config. The wrapper validates their digests
   against the signed layer descriptors and registers the content and
   snapshots locally in containerd. containerd CRI does not contact the
   source registry in this path. CDH fetches registry credentials and
   unwraps encrypted source layer keys within the preparation VM.
   The node sees the source reference and OCI metadata. For workloads that
   require this metadata to be confidential, use the opaque alias and
   synthetic metadata design described above.

4. **Attach and verify in Kata Containers.** The host supplies local ciphertext and
   signed descriptors. The guest uses owner-approved policy to select the
   exact image for that container, checks the full ordered layer set, and
   builds dm-verity over the encrypted lower before opening read-only LUKS.
   The authenticated verity root covers the LUKS header and ciphertext. Invalid
   descriptors fail setup. A changed ciphertext or tree block produces a read
   error when accessed. The guest creates a private, non-swappable memory upper. The host
   upper backing file is not attached to the guest. Creation uses local backing and may contact Trustee for keys.
   Missing or invalid local data must fail without downloading an image.
   [Linux dm-verity documentation](https://docs.kernel.org/admin-guide/device-mapper/verity.html)

## Controls required for a hostile host

| Threat | Required control |
| --- | --- |
| Host launches a replacement worker or guest and asks for keys | The key broker checks TEE evidence, approved boot measurements, owner-approved configuration and workload authorization, and guest role. A preparation identity can obtain source credentials and a narrowly scoped signing capability. A workload identity can unlock its authorized layers. Separate these roles and bind key delivery to the attested guest. The policy must bind the specific workload identity to the authorized resource set. In the tested Trustee path, this includes the approved repository and signed layer identity. |
| Host uses a valid node TLS credential to request another tenant's image | Require mutual TLS, then independently authorize image, repository and sharing domain at the preparation API, including on a cache hit. A node credential identifies the caller. Its possession grants no authority to retrieve plaintext, signing keys, or unlock material. Enforce approved egress destinations and fail on invalid certificates or plaintext downgrade. |
| Host chooses a different image that is correctly signed or otherwise on the guest allowlist | Bind the exact manifest and permitted runtime inputs to the container role in owner-approved policy. The current Kata Containers integration has a guest-wide manifest allowlist that can include the legacy pause image. The host's CRI annotation locates descriptor files. A guest-side check must distinguish the pause role from the workload role and reject swaps. Bind the command, mounts, devices, and sensitive environment as appropriate. Deny host-initiated exec, copy, debug console, and other plaintext export paths unless the owner explicitly authorizes them. |
| Host alters worker scratch while conversion is running | The preparation VM initializes authenticated scratch with a fresh guest-generated key on boot. The host backs the ciphertext. The guest keeps current authentication tags and IVs in non-swappable memory, so modifying ciphertext or replacing it with an older version at the same address fails authentication. The normal-VM test checks host modification and disk replay before and after scratch is recreated. The worker must propagate read errors through staging, conversion, and sealing and publish a descriptor only after all input reads succeed. The worker treats scratch as disposable and recreates it on boot. |
| Host tampers with or replays writable rootfs data | The Conceal Kata integration uses a separate guest `tmpfs` upper with `noswap`; the shim does not attach a writable host backing device. There are no host-disk upper blocks to replay. Unsupported `noswap` fails setup. Data is discarded on teardown and consumes guest RAM. Persistent storage is a separate integration and must provide its own confidentiality, integrity and freshness. |
| Host replays a previously valid signed lower or boot image | An exact manifest and signature establish identity and content integrity. Carry an authorized generation or equivalent policy binding to key release and reject stale generations when policy requires it. A host cannot roll back this policy through local cache state. Revocation cannot retrieve keys already released to running guests or plaintext already copied by an authorized workload. |
| A worker loses owner authorization while a TLS connection is open | Check measured image grants and current owner authorization on requests for resolution, fresh preparation, and cached recovery. Authorize each signature independently. An established TLS connection still requires both checks. These checks were validated on TDX with both Trustee and Vault as worker authorities. |
| Host exploits reuse or waits for the worker to be replaced | Scope reuse to a sharing domain, meaning workloads whose owner permits them to share the same ciphertext. Bind artifact identity to the domain, layer identity and format, and key generation. Authorize key release against the specific artifact and workload policy. A Trustee build with on-demand derivation keeps the root in KBS and derives a key scoped to the configured repository generation and the plaintext DiffID after its attestation and resource policy permit the request. Generation changes require fresh sealed artifacts. Preserve the ability to unlock committed artifacts across worker replacement, or explicitly invalidate them and require a new `PullImage`. Worker scratch is disposable. A replacement worker uses the sharing domain's recovery key and repository to open authenticated, encrypted recovery records. |

Measured configuration has to be approved by the owner. A matching measurement
of configuration selected by the host is insufficient on its own. CoCo's
Init-Data and Trustee policies provide a place to carry and check these
bindings. The writable-storage design must address authentication and replay
separately. [CoCo Init-Data](https://confidentialcontainers.org/docs/features/initdata/)
· [Trustee policies](https://confidentialcontainers.org/docs/attestation/policies/)
· [Linux dm-integrity documentation](https://docs.kernel.org/admin-guide/device-mapper/dm-integrity.html)

## Evidence required for production

- **Worker coexistence.** On a hardware lab node, verify a Kata workload
  starts while the approved Concealer VM is serving. Verify a second
  Concealer pod cannot acquire the node's scheduling slot, and exercise
  replacement while the previous QEMU process still holds the file lock.
- **Source isolation.** From the host, exercise every credential and endpoint
  available to containerd and the wrapper. Verify that authorized metadata
  registration succeeds and source layer plaintext, registry secrets,
  descriptor signing keys, and layer keys remain inaccessible. Run the same
  test with a compromised node client certificate and across sharing domains.
- **Image and runtime policy.** Swap a valid pause descriptor set for a workload
  set, swap two separately authorized workload sets, and substitute an old
  signed set after revocation. Try an unauthorized command, mount or debug
  request. Require failure inside the guest. Verify that an approved pair of
  workloads still shares ciphertext and each has a private upper.
- **Active storage tampering.** Alter staged tar, converted EROFS, and worker
  cache metadata after validation. Require failure before a descriptor is
  signed. Mutate a lower header, ciphertext block, and Merkle tree block in
  the live Kata Containers path. Verify setup rejects invalid descriptors and corrupt
  blocks cause read failure. Exercise scratch and upper replay against the
  chosen production freshness policy.
- **Attestation and networking.** Run positive and negative policy tests in a
  normal VM first. Then repeat on supported confidential hardware with a
  hostile-host test harness. Reject an unapproved worker image, wrong guest
  measurement, wrong Init-Data, untrusted CA, plaintext downgrade, and an
  authenticated caller requesting a forbidden image or resource. Check the
  host's disks, logs, crash state and transport for plaintext and secrets.
- **Lifecycle.** After a successful pull, stop the worker and registry and
  start two real Kubernetes Kata Containers pods. Confirm storage comes from the local
  cache. Replace the worker and exercise an existing image and a different
  manifest sharing a layer. Verify cached backing remains usable under the
  chosen key policy. Decide explicitly whether Trustee may be required at
  guest boot. For online key release, bound its latency and fail closed if
  unavailable.

The existing [standalone smoke test](../test/local-smoke.sh) exercises invalid
DiffID, descriptor signature and image failures, swapped layers, and
dm-verity verification of a modified block. The [preparation VM smoke
test](../concealer/README.md) covers systemd boot, an actual CRI pull, LUKS backing,
and offline image readiness. TDX validation covered preparation for
an approved measurement, worker credential denial for a changed measurement,
and denials after live Vault revocation on the original TLS connection.
The Trustee-only TDX profile also verified pre-enrollment denial, fresh
layer preparation, and denial of resolve, preparation, and cached recovery
after policy revocation on the original TLS connection. The full hostile-host contract still requires the workload and storage tests above.
