# Concealer Helm values

Run `helm show values ./chart` from this directory to see the chart defaults.
[values.example.yaml](values.example.yaml) overrides them for the small TDX
lab fixture. Combine it with the worker authority profile in the deployment
guide.
The [deployment guide](README.md) covers image building,
enrollment, smoke tests, upgrades, and reboot checks.

## Image and placement

| Value | Default | Use |
| --- | --- | --- |
| `image` | Required | Launcher image with QEMU, the kernel, firmware, and guest initramfs. Use a pinned image digest for rollouts. |
| `boot.kernelSHA256` | Required | Approved SHA-256 digest of `vmlinuz` in the launcher image. |
| `boot.initramfsSHA256` | Required | Approved SHA-256 digest of the base `guest.cpio.gz`. |
| `boot.firmwareSHA256` | Required | Approved SHA-256 digest of `OVMF.inteltdx.fd` for TDX or `OVMF.amdsev.fd` for SNP. |
| `imagePullPolicy` | `IfNotPresent` | Use `Never` for an image imported into the node's `k8s.io` containerd namespace. |
| `imagePullSecrets` | `[]` | Kubernetes image pull secret references for the launcher image. |
| `devices.kvmResourceName` | `conceal.io/kvm` | One allocation grants `/dev/kvm` access and also includes `/dev/sev` for SNP. |
| `devices.plugin.enabled` | `true` | Deploy the Concealer device plugin. Disable when an external plugin supplies the configured resource and devices. |
| `devices.plugin.image` | Required when enabled | Concealer device plugin image reference. |
| `devices.supplementalGroups` | `[]` | Numeric supplemental GIDs for the node's device files and QGS socket permissions. |
| `singleton.manageNodeFeatureRule` | `true` | Publish capacity one for `conceal.io/worker-slot` on eligible nodes. Disable when the cluster publishes the same singleton resource. |
| `runtimeClassName` | `concealer` | Name of the RuntimeClass Helm creates and the DaemonSet uses. Choose a distinct name for each release. |
| `runtimeHandler` | `runc` | Existing native CRI runtime handler on the selected nodes. |
| `nodeSelector` | `kubernetes.io/arch: amd64`, `conceal.io/concealer: "true"` | Select the nodes for the configured TEE that should run the DaemonSet. |
| `tolerations` | `[]` | Kubernetes tolerations for those nodes. |
| `tee.tdx.resourceName` | Required | Shared TDX KeyID resource, typically `tdx.intel.com/keys`, advertised by the Kata/KRAB NodeFeatureRule through NFD. Each Concealer pod requests one unit. Override only when all TDX VM users on the node share a different resource. |
| `tee.tdx.qgsDirectory` | Required | Host directory containing the Intel `qgs.socket`. It mounts at `/run/tdx-qgs` in the launcher pod. |
| `tee.snp.resourceName` | Required | Shared SNP ESID resource, typically `sev-snp.amd.com/esids`. Each Concealer pod requests one unit. |
| `tee.snp.cbitpos` | Required | Host CPU encryption bit position, commonly 51. |
| `tee.snp.reducedPhysBits` | Required | Host CPU physical address bit reduction, commonly 1. |

Each release configures exactly one of `tee.tdx` and `tee.snp`. Request the
capacity resource from NFD. Use a dedicated host runtime or device
plugins to supply character devices. The [deployment guide](README.md#capacity-and-device-access)
describes the difference.

## VM, storage, and startup

| Value | Default | Use |
| --- | --- | --- |
| `vm.cpus` | `8` | QEMU vCPU count. |
| `vm.memoryMiB` | `16384` | Guest RAM in MiB, including scratch integrity metadata. |
| `vm.scratchSize` | `512G` | Disposable authenticated scratch size. The `M` and `G` suffixes represent MiB and GiB. |
| `vm.port` | `35802` | HTTPS worker port inside the VM. |
| `vm.hostPort` | `35802` | HTTPS forwarding port on the node's `127.0.0.1`. Set the node ImageService's `-prepare-url` to this port. |
| `vm.kernelArgs` | See chart values | Guest kernel command line. Requires `console=null`, `rdinit=/init` and `systemd.unit=concealer.target`. Also accepts `net.ifnames=0` and an integer `panic=` value. |
| `startup.scratchTimeoutSeconds` | `3600` | Timeout for initializing and mounting authenticated scratch inside the guest. |
| `startup.failureThreshold` | Unset | Deprecated. Existing values are accepted and ignored. Worker authorization controls readiness. |
| `resources.requests` | `8` CPU, `24Gi` RAM, `544Gi` ephemeral storage | Scheduler reservations for the launcher and guest. |
| `resources.limits` | `24Gi` RAM, `560Gi` ephemeral storage | Pod resource limits. Leave room above the guest RAM and scratch size for QEMU, the boot image, and pod overhead. |
| `worker.maxConcurrentPreparations` | `3` | Maximum active layer preparations per node. A preparation holds its slot until it sends the response and removes its scratch files. |
| `worker.maxConcurrentResolutions` | `8` | Concurrent registry metadata resolutions. |
| `worker.maxLayerBytes` | `85899345920` (80 GiB) | Per-layer limit for compressed, expanded, and logical tar bytes. The lab profile uses 256 MiB. |
| `worker.authorization.clientCAPEM` | Required | Public CA for preparation API client certificates. |
| `worker.authorization.grants` | Required | Client public key SHA-256 fingerprints and exact allowed repository and OCI digests, scoped to this worker's Trustee repository. |

Use the largest **expanded** layer to size scratch. The uncompressed tar
can coexist with the EROFS output, and that output can coexist with the
sealed image. Budget roughly twice the expanded layer size per slot,
plus filesystem overhead. Reserve node storage separately for the sealed
cache, which can hold many images. Guest scratch integrity tags consume
about 12 MiB of guest RAM per GiB of scratch.

The defaults allow three active preparations with a per-layer limit of
80 GiB and 512 GiB of scratch. Set one slot and a 220 GiB layer limit to
retain the previous large-layer profile on 512 GiB of scratch. For two
layers of up to 220 GiB, use this starting profile and validate it on the
target hardware:

```yaml
vm:
  cpus: 12
  memoryMiB: 32768
  scratchSize: 1024G

worker:
  maxConcurrentPreparations: 2
  maxLayerBytes: 236223201280

startup:
  scratchTimeoutSeconds: 7200

resources:
  requests:
    cpu: "12"
    memory: 40Gi
    ephemeral-storage: 1088Gi
  limits:
    memory: 40Gi
    ephemeral-storage: 1120Gi
```

Measure scratch setup time and disk throughput on each node class before
setting a rollout timeout. Set `resources.requests.memory` and
`resources.limits.memory` separately from `vm.memoryMiB`. The Pod cgroup
accounts for QEMU, guest memory, and host file cache from buffered scratch
I/O. A higher Pod limit can provide I/O headroom with the same guest RAM.

Before adopting a parallel profile, run a cold pull with the largest expected
layers and check the worker Pod cgroup's `memory.peak` and changes in
`memory.events` (`max`, `oom`, and `oom_kill`). Increases in `max` show
that allocations hit the limit even if the pull completed. Increase the Pod
memory request and limit or reduce concurrency, then repeat the cold pull.
With the kata-deploy chart, `snapshotter.conceal.layerParallelism` can
lower the CRI limit independently of the worker setting.

## Guest networking and outbound proxy

| Value | Default | Use |
| --- | --- | --- |
| `network.subnet` | `10.0.2.0/24` | QEMU user-mode guest subnet. |
| `network.gateway` | `10.0.2.2` | Guest gateway and address for reaching node-local lab endpoints. |
| `network.address` | `10.0.2.15` | Static guest IP. |
| `network.dns` | `10.0.2.3` | Guest DNS address. |
| `network.ipv6.subnet` | Unset | IPv6 guest subnet. Set all four IPv6 values together. |
| `network.ipv6.gateway` | Unset | IPv6 address of the QEMU gateway. |
| `network.ipv6.address` | Unset | Static guest IPv6 address. |
| `network.ipv6.dns` | Unset | Guest IPv6 DNS address, preferred ahead of the IPv4 DNS address. |
| `proxy.httpProxy` | Unset | Proxy origin for outbound HTTP from the guest. |
| `proxy.httpsProxy` | Unset | Proxy origin for outbound HTTPS from the guest. An `http://` CONNECT proxy is supported. |
| `proxy.noProxy` | `[]` | Hosts, IPs, or CIDRs to reach directly. Add `10.0.2.2` for the node-local Trustee and registry in the lab. |

Within each address family, the guest, gateway, and DNS addresses must be
distinct and inside the configured subnet. The optional IPv6 section
enables dual-stack guest networking for Trustee, source registries, and
outbound proxies. QEMU continues using the IPv4 guest address for node-local
worker forwarding. An IPv6-only underlay can use IPv6 for guest egress while
the node ImageService connects over IPv4 loopback. The guest retains both
address families. Use brackets for IPv6 literals in URLs and registry
authorities, for example `https://[fd00:ca::20]:8080` and `[fd00:ca::21]:5000`.

```yaml
network:
  ipv6:
    subnet: fd00:ca::/64
    gateway: fd00:ca::2
    address: fd00:ca::15
    dns: fd00:ca::3
```

Proxy settings apply to the attestation agent, CDH, and source registry
client. Use proxy origins without embedded credentials. Configure host
containerd separately if it needs a proxy to pull the launcher image.
The node ImageService should reach the worker directly. Keep
`127.0.0.1,localhost,::1` in its `NO_PROXY` and `no_proxy` values.

## Key broker, source registry, and worker TLS

| Value | Default | Use |
| --- | --- | --- |
| `keyBroker.trustee.url` | Required | KBS HTTPS origin reachable from the guest. |
| `keyBroker.trustee.caPEM` | Required | Public CA for the KBS endpoint. |
| `keyBroker.trustee.keyRepository` | Required | Trustee repository for sealed-layer keys. |
| `keyBroker.trustee.registryAuthURI` | Unset | KBS resource URI for source-registry credentials if required. |
| `registry.authority` | Required | Source registry hostname or bracketed IPv6 address, with an optional port. |
| `registry.network.tokenURLs` | `[]` | Exact HTTPS token service URLs required by the configured source registry. |
| `registry.network.storageOrigins` | `[]` | Approved HTTPS origins for credential-free blob redirects. |
| `registry.caPEM` | Unset | Additional public CA for the source registry. |
| `registry.policy` | Required | Source image policy. Scope the supported selective-pull rule to the intended source repositories. |
| `workerAuthority` | Required | Configure exactly one of `vault`, `openbao`, or `trustee` for worker authorization, certificate issuance, and descriptor signing. The Trustee profile requires the KBS worker plugin. |
| `workerAuthority.trustee.recoveryKeyURI` | Required with `trustee` | Worker identity resource containing the 32-byte recovery key for the sharing domain. |
| `workerAuthority.trustee.signingPublicKeyPEM` | Required with `trustee` | Public Ed25519 key matching the Trustee worker plugin’s descriptor signer. |
| `workerAuthority.vault.url` | Required with `vault` | Owner-controlled Vault HTTPS origin. |
| `workerAuthority.openbao.url` | Required with `openbao` | Owner-controlled OpenBao HTTPS origin. |
| `workerAuthority.vault.caPEM` | Required with `vault` | Public Vault HTTPS CA. |
| `workerAuthority.openbao.caPEM` | Required with `openbao` | Public OpenBao HTTPS CA. |
| `workerAuthority.vault.tokenURI` | Required with `vault` | Trustee resource for the revocable Vault token. |
| `workerAuthority.openbao.tokenURI` | Required with `openbao` | Trustee resource for the revocable OpenBao token. |
| `workerAuthority.vault.recoveryKeyURI` | Required with `vault` | Separate Trustee resource containing the 32-byte recovery key for the sharing domain. |
| `workerAuthority.openbao.recoveryKeyURI` | Required with `openbao` | Separate Trustee resource containing the 32-byte recovery key for the sharing domain. |
| `workerAuthority.vault.transitSignPath` | Required with `vault` | Vault Transit Ed25519 signing path, such as `transit/sign/concealer`. |
| `workerAuthority.openbao.transitSignPath` | Required with `openbao` | OpenBao Transit Ed25519 signing path, such as `transit/sign/concealer`. |
| `workerAuthority.vault.pkiSignPath` | Required with `vault` | Vault PKI CSR signing path, such as `pki/sign/concealer`. |
| `workerAuthority.openbao.pkiSignPath` | Required with `openbao` | OpenBao PKI CSR signing path, such as `pki/sign/concealer`. |
| `workerAuthority.vault.signingPublicKeyPEM` | Required with `vault` | Public Ed25519 key matching the configured Transit signer. |
| `workerAuthority.openbao.signingPublicKeyPEM` | Required with `openbao` | Public Ed25519 key matching the configured Transit signer. |
| `tls.caPEM` | Required | Dedicated CA for the worker HTTPS endpoint. Give the node ImageService this CA and the descriptor signing public key. |

The chart uses only the settings for the selected authority. Pass PEM
files to Helm using `--set-file`. The pod configuration includes public
certificates and resource URIs. After attestation the guest retrieves the
recovery key, optional registry credentials, and any credential required by
the selected worker authority. Encrypted OCI source
layers also require key-provider metadata the worker can unwrap.

Pin the boot artifacts and enroll the verified reference measurements for
the selected launch profile. Trustee must also verify each node's platform
evidence. Changes to measured guest inputs, including guest settings and
worker concurrency, require comparison against the enrolled measurements
before rollout. TDX and SNP use separate reference sets.
Changing only `vm.hostPort` or the host QGS mount directory leaves the
generated guest initramfs bytes unchanged.

## Verification

Run `./smoke.sh SETTINGS_JSON REQUEST_JSON SIGNING_PUBLIC_KEY CLIENT_CERT CLIENT_KEY` on each
selected node after the rollout. The [deployment guide](README.md#smoke-test)
shows how to export the Helm settings. The verifier prepares a fresh fixture
layer and verifies the signed descriptor, Trustee key reference, and sealed
blob digest. Use [boot-check.sh](boot-check.sh) with the worker held offline
to test Kubernetes startup after a node reboot. A signed-response fixture
can exercise the DaemonSet lifecycle on arm64. TDX quote verification, key
release, and full-size sealing require TDX hardware.
