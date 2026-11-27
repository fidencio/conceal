# Conceal threat model

Conceal is experimental and designed for owner-administered deployments with
explicit sharing domains. It has no tenant isolation boundary. The goal is to keep image-layer
plaintext, workload writes, and usable storage keys inside approved guests or
owner-operated services, and to detect changes to read-only backing before the
workload consumes it. The [current gaps](#current-gaps) limit that goal.

## Who controls what

Assume a privileged attacker controls the Kubernetes inputs, node OS, kubelet,
CRI runtime, node image service, snapshotter, shim, and VM launcher. The attacker
can copy or replace host storage, replay older artifacts, modify OCI requests,
launch other VMs, inspect or interfere with network traffic, and use any
node-held credentials. Availability is outside the threat model.

| Trusted boundary | Responsibility |
| --- | --- |
| Image owner and publisher | Approve exact source images or publishers, control access to private source layers, and define the sharing domain. A registry serving plaintext layers can see that plaintext. |
| Preparation CVM | Verify source policy and OCI digests, convert layers on protected scratch, and publish sealed artifacts. Its measured guest code, including conversion and sealing tools, is trusted. |
| Workload PodVM | Check the allowed manifest, worker signature, ordered layer set and backing integrity, then unlock the approved layers. The workload can read its image and controls what it sends outside the VM. |
| Attestation verifier and key broker | Verify evidence and owner-approved measurements and configuration. Release scoped resources to the approved preparation or workload identity. |
| Worker authority | Check current worker authorization, issue worker certificates, and sign descriptors. Keep signing keys in owner-operated services. |

The TEE hardware, firmware and approved guest software are assumptions. The
owner controls attestation reference values and policy separately from the node.
An attestation report for host-selected inputs is insufficient. Guest build
inputs and plaintext Init-Data are host-readable. Provision sensitive settings,
credentials and keys through attestation-bound Trustee resources in the
reference integration.

## Controls and limits

| Attack | What to enforce |
| --- | --- |
| A node credential requests a forbidden image | Use mTLS and enforce the approved client, source and sharing-domain grants at the worker. Validate registry, token service, storage redirects and TLS endpoints. A local cache hit may skip the worker, so enforce workload authorization in the guest and key broker too. |
| The host launches a replacement guest or crosses roles | Require an approved measurement, configuration, role and resource scope. Scope worker recovery, signing, source pulls and source decryption to preparation. Give workload guests only their authorized keys and, where needed, scoped access to verify a publisher signature. |
| The host alters prepared data | Check worker signatures and exact image and layer identities in the guest. Build dm-verity over the concrete sealed lower, including the LUKS header, before unlocking it. The guest verifies blocks as it reads them. Trustee can use the same source-layer key scope across nodes while each artifact carries its own signed verity root. |
| The host changes or replays preparation scratch | The worker keeps current authentication tags and IVs in private, non-swappable guest memory and generates a new scratch key on boot. This protects against replay during the same boot and after scratch is recreated. The [scratch regression test](../concealer/check-scratch-integrity.sh) exercises both. A preparation read failure must abort publication. |
| The host replays a previously valid artifact or policy | Bind future key release to current owner policy and the approved generation when freshness is required. Revoke worker authorization on requests including recovery and signing. Test revocation on an existing TLS connection. Keys already released and plaintext already read remain usable by their recipients. |
| The host changes the command, mounts or devices, or asks for debug access | Bind an allowed image and runtime inputs to the specific container role in an enforced guest policy. Deny unauthorized exec, debug, copy, and other export paths. Treat the guest-wide manifest allowlist as image admission only. |

Scheduler admission, TEE capacity accounting, and the launcher lock help keep
one preparation CVM per administered node. The host can bypass those controls.
Attestation and live resource authorization still apply to a duplicate VM.
See the [worker placement controls](../concealer/daemonset/README.md#one-worker-per-node).

## Current gaps

- **Host visibility.** The node can see image identities, manifest/config
  data, descriptors, artifact sizes, timing and block access. A public source
  can also be fetched directly by the host. See [host visibility](host-visibility.md)
  for the expected boundary and acceptance checks.
- **Metadata privacy.** Hiding image identity would require opaque aliases,
  synthetic node-facing image metadata, encrypted and authenticated guest
  metadata, and guest-side reconstruction of authorized runtime defaults.
  Sizes, timing, reuse, and public Pod fields can still reveal identity.
- **Conversion trust.** The worker signs the link between the original OCI
  image and the sealed EROFS layers. The PodVM trusts that transformation.
  Optional [publisher verification](source-signatures.md#workload-podvm-verification)
  independently authenticates the source metadata before layer-key release.
  Its attested workload validation is pending.
- **Kata workload writable upper.** Kata owns the container rootfs write
  layer. The pinned integration creates a fresh LUKS2 mapping for each upper,
  and a host can still replay an older ciphertext block within that live
  mapping. Active block authentication and same-boot replay protection for
  this path require work in Kata Containers. The
  [CoCo release notes](https://github.com/confidential-containers/confidential-containers/blob/main/releases/v0.21.0.md#limitations)
  also document the general replay limitation of LUKS-based secure storage.
- **Workload identity and tenancy.** Storage checks alone cannot bind a
  manifest to a container role or enforce a runtime policy. Separate caches
  and certificates do not establish tenant isolation.

## Deployment acceptance

Use the [deployment acceptance guide](development.md#deployment-acceptance)
to validate the selected runtime, TEE, guest builds and owner policies. These
are the security outcomes to verify on a disposable deployment.

1. Accept approved non-debug worker and workload guests. Change a measured
   input and confirm denial. Try worker-only operations as a workload and
   out-of-scope resources from both roles. Verify authorization before and
   after revocation, including requests on an existing connection.
2. Run the [host-visibility checks](host-visibility.md#acceptance-checks) with
   private source and credential canaries. Tamper with preparation scratch
   and replay prior scratch data. Require a failed preparation and no
   published descriptor for the failed layer.
3. Swap two approved image sets across roles, including the pause role where
   applicable, and try unauthorized OCI requests and debug access. Corrupt
   descriptors and require setup to fail. Corrupt a LUKS header, ciphertext
   block and verity tree block, and verify that the guest cannot consume the
   affected data. Where publisher policy is enabled, test a valid signature,
   an absent or invalid signature, and an explicitly allowed unsigned image.
4. Verify [one policy across nodes](cross-node-policy.md#acceptance-checks)
   with independent preparations and actual key release. Exercise stale
   artifacts after a generation change or revocation. Test cache recovery
   with the selected worker deployment and key broker.

Ordinary-VM fixtures can exercise the data path and failure cases. Claims
about host isolation and attested key release require the selected hardware
and production-equivalent policies. Keep measurements and lab results outside
the repository. Reproducible fixture commands are in the
[development guide](development.md).
