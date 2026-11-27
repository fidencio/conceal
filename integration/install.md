# Install Conceal with kata-deploy

The combined kata-deploy chart installs the workload runtime, the Conceal
snapshotter and kubelet image-service router, and the Concealer worker and
device plugin as one Helm release. The worker starts under the native
runtime. Workload RuntimeClasses are gated separately until the node services
and the authorized local worker are ready.

Prepare eligible Linux amd64 kubeadm nodes with containerd, the desired TEE
and its firmware and device access. Provision the node TLS files
(`worker-ca.crt`, `client.crt`, `client.key`, and `worker.pub`) in the directory
configured below. The [worker guide](../concealer/daemonset/README.md) covers
hardware discovery and the `conceal.io/concealer=true` placement label.
Provision an owner-operated Trustee endpoint, reference values and
role-scoped grants. Keep private keys out of Helm values and guest artifacts.
Provide the owner-approved confidential rootfs policy and Trustee trust
configuration through [measured workload InitData](README.md#workload-initdata).
Keep deployment policy out of all Kata guest artifacts.
Use the matching Kata reader and a fresh cache when upgrading from lab
artifacts created before the inner EROFS verity change.
Enroll the workload measurements before starting workloads.

Use the [external Concealer plugin](external-trustee/README.md) to keep
worker authorization, signing, certificate issuance and on-demand derivation
in Conceal. Trustee needs only the KBS resource routing patch for on-demand
keys. A stock Trustee can serve pre-provisioned keys without that patch.

## Install

In `release-values.yaml`, select the matched kata-deploy and Kata payload
images and pin the Conceal node, launcher and device-plugin image references
by digest. In `owner-values.yaml`, set the TEE, worker boot hashes and trust
configuration from the [worker guide](../concealer/daemonset/README.md).
Keep the worker values under `concealer`.

The following selects the TDX workload path and the native-runtime worker.
Set the placeholders and supply the remaining worker values before use.

```yaml
deploymentMode: job
image:
  reference: quay.io/conceal-images/kata-deploy@sha256:<kata-deploy-image-digest>
nodeSelector:
  conceal.io/concealer: "true"
snapshotter:
  setup: [conceal]
  conceal:
    image: quay.io/conceal-images/conceal@sha256:<node-image-digest>
    dataDir: /var/lib/conceal
    credentialsDir: /etc/conceal
    kubeletConfigDir: /var/lib/kubelet
    workerURL: https://127.0.0.1:35802/prepare
    containerdSocket: /run/containerd/containerd.sock
    nativeSnapshotter: overlayfs
shims:
  disableAll: true
  qemu-tdx-runtime-rs:
    enabled: true
    containerd:
      snapshotter: conceal
      forceGuestPull: false
concealer:
  enabled: true
  image: quay.io/conceal-images/concealer@sha256:<launcher-digest>
  runtimeHandler: runc
  devices:
    plugin:
      image: quay.io/conceal-images/concealer-device-plugin@sha256:<plugin-digest>
  tee:
    tdx:
      resourceName: tdx.intel.com/keys
      qgsDirectory: /var/run/tdx-qgs
```

Kata deploy uses `concealer.worker.maxConcurrentPreparations` for the CRI
ImageService. The default is three. An optional
`snapshotter.conceal.layerParallelism` can set a lower CRI limit, or set
the limit for an external worker. Validate the worker's
[scratch and host Pod memory](../concealer/daemonset/values.md#vm-storage-and-startup)
before raising concurrency.

Once the matching charts and images are public, install both charts with:

```sh
helm upgrade --install kata-deploy oci://quay.io/conceal-images/helm/kata-deploy \
  --version 4.4.0-conceal.1 --namespace kata-system --create-namespace \
  -f release-values.yaml -f owner-values.yaml
```

On first install, compare the worker evidence with the owner's approved
reference values and enroll it in Trustee. Run the
[deployment acceptance checks](../docs/development.md#deployment-acceptance) before
enabling workloads. This release installs node components and the worker.
Deploy and administer Trustee as a separate owner trust service.

## Package the release

Fetch the exact release sources from a clean Conceal checkout.

```sh
python3 integration/get-sources.py --release /path/to/new/sources
```

Build the Kata runtime, guest, and kata-deploy installer from these sources.
Use the pinned guest-components build for independent PodVM publisher checks
and the pinned Trustee build for external resource routing. Use Kata's deployment build
with device-mapper and the appropriate TEE assets. The release values must
point to these matching images.

Package the node service, device plugin, and guest build tools from a clean
Conceal checkout with Go, ORAS, Python 3 and `shasum`.

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 make build OUT=out/release
integration/package-images.sh out/release out/images
integration/package-kata-deploy.sh /path/to/new/sources/kata-containers \
  4.4.0-conceal.1 out/charts
```

Build the worker kernel and initramfs using the
[worker build instructions](../concealer/README.md#guest-image). Use the Kata
kernel config for the selected TEE profiles as the starting point for the
Concealer kernel build. For the shared amd64 launcher, build the attestation
agent with SNP and TDX support. Put the resulting `vmlinuz`, `guest.cpio.gz`
and both approved OVMF files in the boot-assets directory. Pin the QEMU base
by digest. Review the guest for credentials and fixture keys before packaging.

```sh
integration/build-launcher.sh HEAD both /path/to/boot-assets \
  "$APPROVED_QEMU_BASE" out/launcher
```

The shared build writes `concealer.oci.tar` and `boot.sha256`, which includes
both firmware hashes. Set `boot.firmwareSHA256` for the TEE selected in
each deployment. The `tdx` and `snp` build options are available for
deployments with separate kernels, guest builds or QEMU packages.
Publish the release images to repositories in the Quay
organization and publish both chart packages to its Helm OCI path. The
organization owner must make the release repositories publicly readable.
Verify that anonymous clients can fetch the pinned manifests and chart.
