# containerd setup

Experimental setup for stock containerd 2.3.7 and the matching Kata and Trustee
branches. Read [status and limitations](status.md) and pin the revisions in the
[integration guide](../integration/README.md) before deploying. Run commands from
the repository root.

## Start Concealer

See the [Concealer guide](../concealer/README.md) to build the systemd
guest and the [DaemonSet guide](../concealer/daemonset/README.md) to run one
per selected node. See the [Helm values reference](../concealer/daemonset/values.md)
for chart options and sizing. The wrapper and snapshotter need the same node-local cache
root. The wrapper also needs the worker's TLS CA in its trust store and the
worker's descriptor verification public key.

For authenticated registries, configure `registry_auth_resource` in the
[preparation VM](../concealer/README.md). The worker retrieves credentials
through CDH and uses its guest HTTPS CA trust. CDH can also unwrap source
layer keys for encrypted OCI images. See [source signatures](source-signatures.md) to require Cosign verification
in the worker. Unsupported publisher requirements fail closed.

## Configure the snapshotter and image service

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

Set `-cri-layer-parallelism` to configure the number of active staging
requests shared across all pulls through this service. It defaults to three.
Choose a limit within the worker's preparation capacity and size its
[scratch and Pod memory](../concealer/daemonset/values.md#vm-storage-and-startup)
for that load. Kubelet's own image pull concurrency can stay at its default
when preparing layers of one image in parallel.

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

### Upstream work on keeping the default CRI endpoint

Containerd's shim plugin proposal includes an external Transfer service and
sketches how a sandbox could supply one.
[Shim plugin proposal #8618](https://github.com/containerd/containerd/issues/8618)

A future Conceal integration could use upstream extension points to keep
kubelet on the default containerd socket. It would still need CRI to route
`PullImage` to the configured preparation backend before the native pull and
make `ImageStatus` check whether the image is ready for the selected
snapshotter. Containerd can share an image record across snapshotters even
when only one has prepared its layers. The stock 2.3.7 setup above uses the
separate ImageService endpoint to handle both calls.

## Configure containerd and Kata Containers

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
not require a containerd fork. This configuration uses the containerd 2.3 pause
image path.

Containerd tracks removal of the CRI pause-image dependency as part of its
shim-managed sandbox work. The upstream experimental runc path uses
`sandboxer = "shim"` and `disable_pause_image_pull = true`. As part of that
work, a PR separates sandbox shim instances from the OCI bundles used to start
container tasks.
[CRI pauseless pods #14106](https://github.com/containerd/containerd/issues/14106) ·
[Shim and bundle separation PR #14647](https://github.com/containerd/containerd/pull/14647)

Use `supplementalGroupsPolicy: Strict` and numeric `runAsUser` and `runAsGroup` for
confidential workloads. Default group merging and named-user resolution in
stock containerd read account files from a host mount. Both operations require
guest-side integration for confidential images. Use explicit Kubernetes mounts
and keep OCI `VOLUME` declarations empty when containerd manages image-defined
volumes.

## Size scratch and cache separately

Budget guest scratch for the larger of the uncompressed layer tar plus its
EROFS copy or the EROFS image plus its sealed copy. The worker deletes temporary
files after serving each layer. Store the committed layers and recovery records
in a separate node cache.
