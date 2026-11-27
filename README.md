# Conceal

<img align="right" src="docs/conceal-logo.svg" alt="Conceal logo" width="140">

Conceal prepares OCI images inside an attested confidential VM and caches
encrypted, mount-ready layers on the node. Authorized workload VMs verify and
unlock those layers instead of downloading and unpacking the image on every boot.
It accepts ordinary and encrypted source images; prepared layers are always
encrypted.

**Under heavy development. Not production-ready. Not a multi-tenant solution.**
Use an owner-administered deployment and sharing domain. Do not treat Kubernetes
namespaces, node client certificates, or separate cache directories as isolation
between mutually untrusted tenants. APIs, configuration, and storage formats can
change. Read [status and limitations](docs/status.md) before deploying.

## Why did we build this?

Guest-pull downloads and prepares the image inside each fresh workload VM.
Each VM repeats verification, decryption when needed, and unpacking.
Conceal moves preparation into CRI
`PullImage` and reuses encrypted read-only filesystems across authorized workloads
on the same node.

| | Guest-pull | Conceal |
| --- | --- | --- |
| Preparation | Each fresh workload VM prepares its image | A separate attested worker prepares missing layers |
| Reusable node storage | None across workload VMs | Encrypted EROFS layers ready to mount |
| Repeat workload startup | Download and verify layers, decrypt when needed, and unpack | Verify descriptors and backing, obtain keys, and mount |
| Added infrastructure | Guest-pull integration and key broker | Preparation worker, node services, and matching guest and authority integrations |

The intended gain is less repeated preparation. Cold pulls still pay download,
conversion, and encryption costs. General performance improvements have not
been established; workload startup may still need the key broker.

**Conceal is intentionally temporary.** It bridges existing OCI images to
reusable, mount-ready layers while native signed EROFS distribution matures.
Plan to switch to native EROFS as soon as it is ready for your workloads and
broadly adopted by publishers and runtimes.
See the [native EROFS roadmap](docs/erofs-format.md#native-erofs-roadmap).

## How it works

1. The node routes a confidential image pull to Concealer, the preparation worker.
2. Inside the CVM, the worker checks authorization and source digests, prepares
   EROFS layers, and encrypts them before returning them to the node.
3. The node caches ciphertext, signed layer descriptors, encrypted recovery
   records, and public OCI metadata.
4. The workload guest verifies the ordered descriptors, obtains authorized keys,
   and verifies and mounts the encrypted backing. Writable storage is private to
   that workload.

The containerd path uses stock containerd 2.3.7, a proxy snapshotter, and a
separate CRI image-service wrapper. The CRI-O path requires a matching adapter
and Conceal's prepared-image service; no containerd daemon is involved. Both
need modified Kata and Trustee components from the
[pinned integration branches](integration/README.md), not just this repository.

## Current limits

- **Publisher verification:** Concealer can enforce public-key Cosign
  `sigstoreSigned` policy on the source image before repacking, with the
  publisher key supplied by Trustee. The optional guest integration adds
  independent PodVM enforcement per approved image. Attested workload
  validation is pending. See [source signatures](docs/source-signatures.md).
- **Conversion is trusted.** The approved worker connects the original OCI image
  to the prepared filesystem. Workload verification of a descriptor and its
  dm-verity root does not independently prove that conversion was correct.
- **Kata writable upper:** the pinned integration encrypts the container
  rootfs write layer. Active block authentication and same-boot replay
  protection require work in Kata Containers. See the [threat model](docs/threat-model.md#current-gaps).
- **Metadata stays visible.** References, OCI config, layer identities, sizes,
  and access patterns are exposed. A host that can download a public source image
  can also read that image, regardless of prepared-cache encryption.
- **No execution allowlist or lazy delivery.** Storage integrity does not restrict
  which programs a workload can execute. Required prepared layers are fetched
  completely before image readiness.

See the [threat model](docs/threat-model.md).

## Build, deploy, and contribute

- [Build, tests, and source layout](docs/development.md)
- [containerd setup](docs/containerd.md)
- [Experimental CRI-O setup](docs/crio.md)
- [Architecture and node storage](ARCHITECTURE.md)
- [Matched dependency revisions](integration/README.md)
- [Component contracts](docs/contracts.md) and [Concealer wire protocol](api/README.md)
- [EROFS layer format and containerd #12081](docs/erofs-format.md)
- [Host visibility](docs/host-visibility.md)
- [Cross-node policy requirements](docs/cross-node-policy.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE) for attribution.

## Worker deployment options

Keep the preparation CVM separate from workload VMs. The existing options are:

- **Standalone CVM:** build the systemd preparation guest and run it independently
  of Kubernetes. See the [worker guide](concealer/README.md).
- **CVM inside a Kubernetes Pod:** the existing native-runtime Pod launches QEMU;
  the worker runs inside that CVM. See the
  [DaemonSet guide](concealer/daemonset/README.md).

Running the worker application inside a **Kata-managed confidential PodVM** is a
separate deployment mode and is deferred to the future. The existing CVM
launcher, guest build, device plugin, and chart remain part of this repository.
