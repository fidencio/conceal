# Conceal

<img align="right" src="docs/conceal-logo.svg" alt="Conceal logo, a violet pixel-art envelope with a red wax seal" width="180">

Conceal is a confidential snapshotter for containerd, created for VM-based
runtimes with trusted execution environment (TEE) support. It accepts ordinary
and encrypted OCI images and always seals the prepared layers. Image pulls
finish before container creation. Containers on the same node can share
encrypted read-only layers and use separate non-swappable guest-memory uppers.

Conceal also provides an experimental prepared-image service for integration
with CRI-O through a matching adapter. It uses the same Concealer worker,
sealed cache, signed descriptors, and Kata guest verification. See the
[CRI-O integration guide](docs/crio.md) for configuration and current limits.

The deployment examples use the tested Confidential Containers (CoCo)
integration with Kata Containers, Trustee, and CoCo guest-components.
The Trustee-only worker profile uses KBS for authorization, certificate
issuance, and descriptor signing. Vault and OpenBao are also supported as
worker authorities. Other integrations can implement the same security
and runtime requirements described in the [architecture](ARCHITECTURE.md#integration-scope).

## Motivation

Publishing OCI-encrypted images and using Kata Containers guest pull can be sufficient
when only attested workload guests receive the decryption keys and the startup
cost is acceptable. Each workload VM still has to fetch, decrypt, decompress,
and unpack its image. Caching encrypted OCI blobs can save network traffic.
It still leaves the guest with decryption and unpacking, which can dominate
startup for model images that are hundreds of gigabytes.

Conceal moves that work into CRI `PullImage` and prepares layers once for
authorized workloads on the same node. The node caches a mount-ready encrypted
EROFS layer, and each Kata Containers workload VM independently verifies and unlocks it.
`CreateContainer` and `StartContainer` use local image backing. Workload startup
may still need the key broker for key release and remains subject to kubelet's
`runtimeRequestTimeout`.

<details>
<summary>Compare Kata Containers guest pull with Conceal</summary>

[![Side-by-side CRI flow for Kata Containers guest pull and Conceal](docs/guest-pull-comparison.svg)](docs/guest-pull-comparison.svg)

</details>

## Architecture

Concealer runs a standalone preparation VM on each selected node, separately from
the Kata Containers workload VMs. During `PullImage`, it fetches and verifies the OCI image,
converts missing layers to EROFS, and encrypts them before publishing them to
the node. The CRI wrapper registers the verified OCI metadata locally in
containerd.

See [Architecture](ARCHITECTURE.md) for the full flow and its trust boundaries.

See [What stays on the node](ARCHITECTURE.md#what-stays-on-the-node) for a
side-by-side comparison with containerd’s built-in EROFS snapshotter.

The containerd path uses a proxy snapshotter and CRI image-service wrapper.
The CRI-O path selects a private prepared-image service per runtime handler
and requires no containerd daemon. Its retained infra task uses the CoCo pause
bundle in the Kata guest; workloads use sealed backing without a shared
filesystem. CRI-O validation currently uses normal VMs and fixture keys.

## Deploy on Kubernetes with containerd

### Start Concealer

See the [Concealer guide](concealer/README.md) to build the systemd
guest and the [DaemonSet guide](concealer/daemonset/README.md) to run one
per selected node. See the [Helm values reference](concealer/daemonset/values.md)
for chart options and sizing. The wrapper and snapshotter need the same node-local cache
root. The wrapper also needs the worker's TLS CA in its trust store and the
worker's descriptor verification public key.

For authenticated registries, configure `registry_auth_resource` in the
[preparation VM](concealer/README.md). The worker retrieves credentials
through CDH and uses its guest HTTPS CA trust. CDH can also unwrap source
layer keys for encrypted OCI images. The selective pull path supports
the `insecureAcceptAnything` source signature policy and fails closed for rules
that require signature verification. It verifies TLS and OCI digests.
Production source authorization needs a trusted verifier for the selected
manifest.

### Configure the snapshotter and image service

Run the proxy snapshotter and the image service wrapper as separate processes.
The example uses the Kata Containers runtime-rs QEMU NVIDIA GPU profile for
AMD SEV-SNP. For Intel TDX, use `kata-qemu-nvidia-gpu-tdx-runtime-rs` and its
TDX configuration file. The socket directory must exist and be accessible
to the service user.

```sh
out/conceal -socket /run/conceal/snapshotter.sock \
  -root /var/lib/conceal
```

```sh
out/conceal -cri-image-socket /run/conceal/images.sock \
  -containerd-socket /run/containerd/containerd.sock \
  -snapshotter conceal \
  -native-snapshotter overlayfs \
  -root /var/lib/conceal \
  -prepare-url https://worker.example.com/prepare \
  -prepare-ca /etc/conceal/worker-ca.crt \
  -prepare-client-cert /etc/conceal/client.crt \
  -prepare-client-key /etc/conceal/client.key \
  -worker-public-key /etc/conceal/worker.pub
```

Point kubelet's image endpoint at the wrapper and its runtime endpoint at
containerd.

```yaml
containerRuntimeEndpoint: unix:///run/containerd/containerd.sock
imageServiceEndpoint: unix:///run/conceal/images.sock
featureGates:
  RuntimeClassInImageCriApi: true
```

The feature gate lets kubelet send the RuntimeClass handler on `PullImage`
and `ImageStatus`. Set `snapshotter = "conceal"` for each containerd runtime
handler that uses Conceal. The wrapper forwards pulls for every other
snapshotter to containerd's regular image service. For shared image records,
the wrapper checks readiness against the handler's configured snapshotter.
Requests without a handler use containerd's default runtime.
Set `-native-snapshotter` to the CRI images plugin's default snapshotter for
runtimes that inherit it. If you explicitly configure transfer unpack
platforms, include each snapshotter and platform you use.

### Configure containerd and Kata Containers

Add the `conceal` proxy plugin and merge these settings into the installed
Kata Containers RuntimeClass configuration. This example uses containerd
2.3.7 and a Kata Containers runtime-rs build with Sandbox API support. The
shim sandboxer resolves the executable from `runtime_type`, so use the
absolute path to the Rust shim there. Set `options.ConfigPath` to the
installed configuration for the selected TEE.

```toml
[proxy_plugins.conceal]
  type = "snapshot"
  address = "/run/conceal/snapshotter.sock"

[plugins."io.containerd.cri.v1.images"]
  snapshotter = "overlayfs"

[plugins."io.containerd.cri.v1.images".pinned_images]
  sandbox = "registry.k8s.io/pause:3.10.2"

[plugins."io.containerd.cri.v1.images".runtime_platforms.kata-qemu-nvidia-gpu-snp-runtime-rs]
  snapshotter = "conceal"

[plugins."io.containerd.cri.v1.runtime".containerd]
  default_runtime_name = "runc"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
  snapshotter = "overlayfs"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.kata-qemu-nvidia-gpu-snp-runtime-rs]
  runtime_type = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
  runtime_path = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
  sandboxer = "shim"
  snapshotter = "conceal"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.kata-qemu-nvidia-gpu-snp-runtime-rs.options]
  ConfigPath = "/opt/kata/share/defaults/kata-containers/runtime-rs/runtimes/qemu-nvidia-gpu-snp-runtime-rs/configuration-qemu-nvidia-gpu-snp-runtime-rs.toml"
```

For TDX, replace `snp` with `tdx` in the handler and configuration path.
The handler and snapshotter have separate names. The Kubernetes RuntimeClass
`handler` must match the keys under containerd's `runtimes` and
`runtime_platforms` tables. Conceal's snapshotter name defaults to `conceal`.

To register Conceal under a different snapshotter name, such as `lacrado`,
use that name in each of these settings.

- Register the plugin as `[proxy_plugins.lacrado]`.
- Set `snapshotter = "lacrado"` in each runtime entry that uses Conceal.
- Set `snapshotter = "lacrado"` in the corresponding CRI image service
  `runtime_platforms` entries.
- Start the CRI image wrapper with `-snapshotter lacrado`.
- Update any explicit transfer `unpack_config` entries that reference Conceal
  to use `snapshotter = "lacrado"`.

The Kata Containers pull requests describe the
[absolute shim path and Sandbox API settings](https://github.com/kata-containers/kata-containers/pull/14560)
and [per-profile NVIDIA runtime defaults](https://github.com/kata-containers/kata-containers/pull/14369).
Conceal targets the
[containerd 2.3 LTS line](https://containerd.io/releases/); the Go module pins
2.3.7 and its matching API module.

Stock containerd 2.3 checks for a host-side pause-image record before starting
any sandbox, including one managed by Kata's Sandbox API. Preload the public
image configured in `pinned_images.sandbox` through containerd's native image
service during node provisioning, before taking registries offline. Kata
continues to use its guest-resident pause bundle. This host-side metadata
requirement is separate from confidential workload image preparation and does
not require a containerd fork. The 2.4-only `disable_pause_image_pull` option
is not used by this configuration.

Use `supplementalGroupsPolicy: Strict` and numeric `runAsUser` and `runAsGroup` for
confidential workloads. Default group merging and named-user resolution in
stock containerd read account files from a host mount. Both operations require
guest-side integration for confidential images. Use explicit Kubernetes mounts
and keep OCI `VOLUME` declarations empty when containerd manages image-defined
volumes.

### Size scratch and cache separately

Budget guest scratch for the larger of the uncompressed layer tar plus its
EROFS copy or the EROFS image plus its sealed copy. The worker deletes temporary
files after serving each layer. Store the committed layers and recovery records
in a separate node cache.

## Test locally

### Go tests

```sh
go test ./...
CONCEAL_TEST_UNIX_SOCKET=1 go test ./cmd/conceal
```

The second command exercises the snapshot RPC over a real temporary Unix socket.

### Linux smoke test

Run on a disposable Linux VM with root, loop devices, dm-crypt, dm-verity,
EROFS, OverlayFS, containerd 2.3.7, and `mkfs.erofs`, `mkfs.ext4`,
`cryptsetup`, `veritysetup`, `openssl`, `curl`, Go, Python 3, and Skopeo on
the worker's PATH.

```sh
mkdir -p out
go build -o out/conceal ./cmd/conceal
go test -c -o out/local.test ./test
cp test/local-smoke.sh test/local-seal.sh test/local-registry.py out/
install -m 0755 "$(command -v containerd)" out/containerd
sudo bash out/local-smoke.sh out
```

The runner starts its own containerd daemon, uses loopback ports 35801 and
35802, and leaves logs and fixture data in a private temporary directory.
It covers cold pulls over HTTPS, reuse across manifests, and creation through
a Sandbox API test shim while the worker and registry are stopped. It checks
LUKS2 and dm-verity, rejects invalid DiffIDs, wrong-image descriptors, swapped
layers, modified blocks, and missing backing, and checks overlay whiteouts and
write isolation. It also verifies that the proxy cache contains sealed backing
and descriptors and excludes the original OCI blobs and test keys.

For a separate QEMU guest boot test, see the
[preparation VM smoke test](concealer/README.md#smoke-test).
