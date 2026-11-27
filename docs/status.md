# Status and limitations

Conceal is under heavy development, not production-ready, and not a multi-tenant
solution. APIs, configuration, policy, and storage formats can change. The current
scope is an owner-administered deployment with an explicitly approved sharing
domain. Namespaces, node certificates, and separate caches do not establish
isolation between mutually untrusted tenants.

## Current gaps

- **Publisher verification:** Concealer supports a public-key Cosign subset of
  `sigstoreSigned`. The current workload PodVM verifies the prepared backing and
  worker signature. Its independent publisher check requires the matched guest
  integration in [source signatures](source-signatures.md).
- **Conversion trust:** the approved worker maps source layers to prepared
  filesystems. The workload guest verifies its statement and backing integrity;
  it does not independently reconstruct the conversion.
- **Kata writable upper:** the pinned Kata integration encrypts the container
  rootfs write layer. Active block authentication and same-boot replay
  protection require work in Kata Containers. See the [threat model](threat-model.md#current-gaps).
- **Host visibility:** the original OCI metadata and identifiers are visible.
  The containerd smoke runner checks the documented cache boundary with canaries.
  Metadata hiding and deployment checks for credentials, scratch and failure
  paths remain open. See [host visibility](host-visibility.md).
- **Cross-node policy:** the policy fixture exercises two worker identities and
  exact layer-key scope. A two-node attested deployment under one policy still
  needs validation. See [cross-node policy](cross-node-policy.md).
- **Runtime policy:** image authorization does not by itself bind a manifest,
  command, environment, mounts, and devices to a container role. Storage
  integrity is not an execution allowlist.
- **Pinned indexes:** the worker verifies index membership during preparation.
  Workload integration for a signed index still needs end-to-end testing.
- **Operations:** accounting, lower-cache garbage collection, resource exhaustion,
  reboot/replacement recovery, upgrade compatibility, SELinux, and TEE capacity
  need further work. Cache readiness does not guarantee offline guest key release.
- **Performance:** complete layers are prepared and delivered before image
  readiness. Lazy delivery, distributed caching, and general startup speedup
  claims are not established capabilities.

## Integration requirements

Use the [matched revisions](../integration/README.md), scoped source access, and
separate worker/workload authorization. Attestation and owner-approved guest
policy remain necessary. Already released keys cannot be retrieved by revoking
future access; the host can always deny CPU, storage, and network service.

Standalone and native-runtime Pod-hosted CVMs are retained deployment options.
The worker running inside a Kata-managed PodVM belongs to a later PR. The CRI-O
adapter is experimental and has additional [limits](crio.md#validation-and-limits).

The [contracts](contracts.md) describe interoperability requirements, and the
[development guide](development.md) provides fixture commands. Use the
[deployment acceptance checks](development.md#deployment-acceptance)
and [worker deployment checks](../concealer/README.md#validate-the-worker-deployment)
to validate the actual hardware, runtime and policy.
