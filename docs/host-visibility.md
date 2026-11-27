# Host visibility

**Current boundary, not a completed confidentiality claim.** The node image
service is outside the trusted VM. Anything it receives or stores is visible
to a privileged host, including fields a well-behaved implementation never logs.
The [contracts](contracts.md) make these exchanges explicit.

| Data | Current path | What remains to do |
| --- | --- | --- |
| Source reference, manifest/index, config, layer digests and DiffIDs | Returned to or processed by the node image service | Opaque host-facing references and authenticated encrypted metadata if identity/config privacy is required |
| Image default command, environment, labels and user | Original OCI config is registered on the node | Guest-side configuration assembly and policy binding; never put secrets in current host-visible defaults |
| CRI credentials and sandbox metadata supplied by the caller | The node receives them, even though confidential pulls do not use CRI credentials for registry access | Prevent callers supplying secrets to the host; worker-side credentials cannot undo an earlier disclosure |
| Private source credentials and source/layer keys provisioned through the guest broker | Intended to stay in approved guests and owner services | Inspect all disk, subprocess, transport, logging and failure paths; verify resource-policy scope |
| Source plaintext and converted filesystem | Preparation uses guest scratch; the node receives encrypted backing | Validate scratch protection, cleanup, crash behavior and source access restrictions |
| Descriptors, backing sizes, key resource names, timing and block access | Public on the node | Separate metadata/access-pattern protection design if needed |
| Workload runtime inputs from a Pod or host-generated OCI spec | Public to the host/control plane | A protected guest input mechanism and guest-side checks if these inputs must be secret |

Encrypting prepared layers does not hide a public source image from a host that
can fetch it directly. Nor does it hide identifiers or metadata embedded in
plaintext descriptors, InitData, or Pod inputs. Control source access separately.

## Acceptance checks

The [local smoke test](development.md#linux-smoke-test) checks the containerd
path with a synthetic image. Before the native pull, it looks for the original
config marker in containerd and scans the node cache, containerd state and
logs for the layer plaintext marker and raw fixture keys. It then reads the
plaintext marker through the verified, unlocked filesystem. The scan covers
these files and byte patterns. Guest attestation, private source credentials,
host-visible scratch and crash state require deployment checks.

Use a private synthetic image with distinct canaries in layer contents and
config metadata, plus separate fixture credential canaries. Resolve, prepare,
cache, boot a workload, replace the worker, and exercise denied/failed requests.
Inspect node-visible requests, metadata, backing, scratch, logs, temporary files,
and process inputs. Verify that expected public canaries remain public and that
secrets have not leaked. A string search alone cannot prove confidentiality;
trace the interfaces and test a host able to modify inputs and backing.

For a future metadata-hiding path, require opaque node-facing identities,
encrypted/authenticated config and descriptors, guest-side reconstruction of
runtime defaults, and binding to the authorized publisher/source identity.
Repeat tamper, substitution, replay, and cache-recovery checks. This redesign is
not implemented by the current service. Keep test evidence outside the repo.
