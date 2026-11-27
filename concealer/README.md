# Concealer

**Experimental, owner-administered deployment.** See
[status and limitations](../docs/status.md).

Deploy one preparation CVM on each selected workload node. Start it directly
under a node-local supervisor, or use the [DaemonSet](daemonset/README.md)
to launch the same guest through QEMU in a native-runtime Pod. Both modes
use the guest's systemd units for networking, authenticated scratch,
attestation and the HTTPS worker. Kata runs the workload PodVMs separately.
Hosting the worker application in a Kata-managed PodVM is future work.

The examples below use the tested CoCo guest-components and Trustee path.
The Trustee-only profile uses KBS for worker identity and signing. The Vault
and OpenBao profiles use their respective worker authorities. A guest image can select
compatible attestation and secret-delivery executables. Other backends
must preserve the [integration requirements](../ARCHITECTURE.md#integration-scope).

## Guest image

Treat the guest image, initramfs, and measured settings as host-readable.
Put provisioned secrets in Trustee, and give the attested guest access to the
specific resources it needs. Keep only public configuration and resource
references in guest build inputs. The guest generates its runtime private keys
after boot. Owner signing keys stay with the signing authority.

For source publisher policy, supply `policy.json` in the standalone
provisioning directory or set the Pod launcher's measured registry policy.
The standalone attested base image defaults to rejecting source pulls until a
policy is supplied. See [source signatures](../docs/source-signatures.md).

`build-initramfs.sh` uses [mkosi](https://mkosi.systemd.io/) and the minimal
Ubuntu package set in [mkosi.conf](mkosi.conf). It packages the Go binaries
and [systemd units](systemd/) into a gzipped cpio archive for QEMU. The
normal-VM image includes fixture configuration and keys.

Build the amd64 Concealer kernel on a Linux amd64 builder using a clean Linux
source tree for the same version as the starting Kata kernel config.
`build-kernel.sh` enables `dm-zero` and `dm-snapshot` as built-in targets for
the worker's disposable scratch and saves the resolved config alongside the
kernel. Use the resulting `vmlinuz` to build the Concealer launcher.

```sh
bash concealer/build-kernel.sh /path/to/linux-source \
  /path/to/kata/share/kata-containers/config-<version> out/boot-assets
```

A confidential deployment needs an owner-approved measured boot
configuration and attested secret provisioning. A signed unified kernel
image can bind the kernel, early userspace, and root-verification
configuration. [UEFI boot components](https://systemd.io/ROOTFS_DISCOVERY/)

On a Linux builder, assemble the guest after preparing the public trust and
resource configuration below. The provisioning directory also needs the
guest CA bundle (`ca.crt`) and resolver settings (`resolv.conf`).

```sh
make build
bash concealer/build-initramfs.sh \
  out/concealer-init out/conceal /path/to/worker-provisioning out/guest.cpio.gz
```

For a direct deployment, use the kernel, firmware and boot arguments
approved for the target TEE. Configure the node-local supervisor to attach
dedicated disposable scratch and forward the worker's HTTPS endpoint to
node loopback. Provision client TLS credentials in the node image service.
For a Kubernetes deployment, the [DaemonSet guide](daemonset/README.md)
configures those bindings through the launcher and chart.

## Trustee-backed layer keys

The worker and Kata Containers use the same key URI for each plaintext DiffID,
`kbs:///<repository>/confidential-layer/<DiffID hex>`. In a Trustee build
with on-demand layer derivation, configure a repository as a sharing
domain and key generation under the existing resource plugin.

```toml
[[plugins]]
name = "resource"
storage_backend_type = "kvstorage"

[plugins.confidential_layer_keys]
model-v2 = "/run/secrets/model-v2-layer-root"
```

Mount a 32-byte random root at that path only on the owner-operated KBS
replicas. Keep the root stable across replicas and restarts. KBS derives
the scoped key after its existing attestation and resource policy permit
the request. The worker signs the same resource URI into the descriptor,
and Kata Containers requests the same key when it unlocks the lower. A new DiffID
can be prepared without inserting a key resource first. The root never
leaves KBS. Each LUKS image still gets its own random volume key.

Use a new repository name when switching from stored keys to derived
keys or rotating the root. Configure both the worker and the Kata Containers guest
for that generation and start it with a fresh cache. Keep legacy
repository keys available for any earlier artifacts still in use.
Unconfigured repositories continue to use pre-provisioned keys. A
Trustee build without derivation support also uses the pre-provisioned
path. Registry authentication and source unwrap resources remain stored
separately. Authorize preparation and workload roles in the resource
policy and bind workload release to the authorized layers.

Build `cdh-oneshot` and `ttrpc-aa` from guest-components with KBS support
(`bin,ttrpc,kbs,openssl-vendored` plus the target attester feature when
deploying on a TEE). Put `cdh-oneshot`, `ttrpc-aa`, `aa.toml`, and
`cdh.toml` in the provisioning directory. The builder includes CDH and AA
only when `config.json` sets `key_repository`. Configure AA's `[token_configs.kbs]` and CDH's
`[kbc]` (using `cc_kbc`) with the HTTPS URL and CA for your Trustee.
Use the default AA socket in CDH. Set these fields in the worker VM's
`config.json` and omit `fixture_keys`.

```json
{
  "key_repository": "model-v2",
  "aa_config": "/etc/concealer/aa.toml",
  "cdh_config": "/etc/concealer/cdh.toml",
  "seal": "/usr/bin/seal-with-key"
}
```

For an attested worker, set `worker_authorization` to
`/etc/concealer/worker-authorization.json` in `config.json`. For Vault or
OpenBao, set `worker_vault` to `/etc/concealer/worker-vault.json`. For the
Trustee worker authority plugin, set `worker_trustee` to
`/etc/concealer/worker-trustee.json` and configure `aa_config`. Include the
authorization file and one authority configuration file in the provisioning
directory. Leave the fixture-only `tls_cert`, `tls_key`, and `signing_key`
fields unset. The [DaemonSet chart](daemonset/README.md#use-trustee-as-the-worker-authority)
generates the measured authority configuration from Helm values.

For a private source registry, add `"registry_auth_resource":
"kbs:///model-v2/registry-auth/models"` to this guest configuration. Store a
`containers-auth.json` resource with credentials scoped to the required
registry and repositories, and authorize only the preparation VM to read it.
Set `aa_command` and `cdh_command` to absolute guest paths to select
compatible provider executables already present in the guest image. AA must
serve the guest-local attestation socket. The CDH provider must implement
the worker’s one-shot resource and unwrap commands.

The worker fetches it through CDH. Skopeo and the selective blob downloader
read it from a sealed anonymous memory file that is closed after each request.
The CRI wrapper registers the returned metadata locally, so kubelet can pull
without an imagePullSecret and the node needs no source credentials. The
original OCI config and manifest remain visible to the node.

Encrypted source layers use CDH's unwrap operation for the
`org.opencontainers.image.enc.keys.provider.attestation-agent` annotation.
Authorize the preparation VM to unwrap those source keys. The destination
EROFS sealing keys use the separate `confidential-layer` resources described
above.

In the Kata Containers guest, configure AA and the CDH daemon for the same Trustee.
Set `key_repository` in the `confidential-rootfs.json` entry of the
[measured workload InitData](../integration/README.md#workload-initdata)
alongside the approved manifest digests and worker public key. The Kata Containers
agent rejects descriptors for any other repository before requesting a
key. Authorize the preparation and workload identities separately in Trustee
policy. Both may obtain keys for their authorized layers. Preparation gets
source pull, unwrap and signing access. If the optional PodVM publisher check
needs authentication to fetch private source metadata or signatures, grant
only the credentials it needs to verify that source.
[Trustee policies](https://confidentialcontainers.org/docs/attestation/policies/)

`PullImage` still does the registry download, conversion, and sealing.
Starting a container with a cached image can require Trustee access to
unlock the lowers. An air-gapped cluster can use a Trustee deployment
inside the air gap. The repository above scopes key lookup and cache reuse.
Attestation policy determines who can read those resources.

## Validate the worker deployment

Follow the [deployment acceptance checks](../docs/development.md#deployment-acceptance)
for the complete image-to-workload path. Validate the worker on each intended
TEE and node profile with the chosen launcher, storage, and worker authority.

1. **Boot and identity.** Verify the measured kernel, boot configuration,
   firmware as applicable, and guest artifacts against the owner's approved
   references. Confirm the verifier accepts the intended TCB and non-debug
   guest and rejects a changed measured input. Confirm protected scratch,
   recovery-key retrieval and the expected worker TLS identity before serving
   requests. Exercise the actual Trustee and registry network paths.
2. **Placement and isolation.** Start a Kata workload while the worker is
   preparing an image. Verify both fit the hardware slot budget and the
   selected devices and sockets work under the installed node security
   policy. For a standalone CVM, verify the supervisor prevents overlapping
   instances and releases the VM slot after exit. For the DaemonSet, test
   [scheduler admission and the QEMU lock](daemonset/README.md#one-worker-per-node),
   including a replacement while the original QEMU still holds the lock.
3. **Cold pull under load.** Use representative pinned images, including the
   largest expanded layer and the intended concurrency. Verify scratch
   initialization, preparation latency, repeated CRI pulls, and workload
   startup. Measure guest memory and the launcher Pod cgroup where applicable,
   including host page cache charged for scratch I/O. Size scratch for
   staging and sealing, and budget durable sealed cache independently.
   A fresh single-layer worker request is an initial check of this path.
4. **Failure and recovery.** Run the worker smoke test for the chosen mode
   with an approved fresh layer, a missing client certificate, and a denied
   source. Revoke authorization with an existing connection and verify future
   requests fail. Restart the worker and confirm scratch is recreated and
   committed cache can still be used under the intended policy. Test
   cancellation, storage exhaustion and failed preparation without a partial
   artifact becoming ready. Verify native pulls and node startup while the
   worker is unavailable. Use the
   [DaemonSet checks](daemonset/README.md#smoke-test) for that mode.

## Smoke test

Use an arm64 Linux test node and a QEMU `virt` machine, a Linux
kernel with initramfs, devtmpfs, virtio network and block, loop, ext4,
device-mapper, dm-crypt, dm-verity, dm-integrity, and the crypto support
for authenticated AES-XTS with HMAC-SHA256 built in.
Use
containerd 2.3.7, mkosi 26, Python 3, curl, iproute2, OpenSSL, cpio, and gzip
on the build and test host. Build the guest binaries for the target
architecture and use an ABI compatible with the Ubuntu guest. Use
`QEMU_ACCEL=tcg` to run the smoke test without nested KVM.

Run these commands from the snapshotter repository root with a compatible guest kernel.

```sh
mkdir -p out
CGO_ENABLED=0 go build -o out/concealer-init ./cmd/concealer-init
CGO_ENABLED=0 go build -o out/conceal ./cmd/conceal
go test -c -o out/local.test ./test
sudo env QEMU=/path/to/qemu-system-aarch64 bash concealer/smoke.sh \
    out/concealer-init out/conceal out/local.test /path/to/vmlinux
```

The script makes a disposable TAP network and a scratch disk, boots the systemd guest,
pulls a two-layer image with stock containerd through the CRI wrapper, then
verifies that both cached lower files have LUKS headers and checks image
readiness with the VM and registry stopped. It prints the
directory containing the guest, registry, and containerd logs.

## Scratch disk

The guest authenticates the backing disk using tags and IVs stored in
private memory. If scratch setup fails, the worker does not start. The
design follows published work on replay protection for confidential VMs.
[Replay protection for data at rest](https://doi.org/10.1145/3779208.3785385)

The guest needs loop devices, non-swappable tmpfs, `dm-zero`, `dm-snapshot`,
dm-integrity with detached metadata, and authenticated dm-crypt with AES-XTS
and HMAC-SHA256. Ext4 mounts on a transient snapshot that serves untouched
chunks from `dm-zero` and writes changed chunks to the authenticated backing.
The guest generates a fresh key on each boot and keeps the snapshot map, tags,
and IVs in private memory. Budget roughly 12 MiB of guest memory per GiB of
backing disk for the integrity metadata, plus fixed overhead and the snapshot
map. Scratch is disposable across boots.

Run `sudo bash concealer/check-scratch-integrity.sh out/concealer-init` in a disposable
Linux VM to test host tampering and replay. The test modifies a committed
ciphertext block and restores both an older block and a whole-disk snapshot
while the same mapping is active. It also restores the old disk after
recreating scratch with new tags and a fresh key. Each case must fail with
a read error.

Fixture provisioning copies TLS and signing key files into the initramfs.
Use it only for normal-VM testing. For a confidential deployment, use the
attested provisioning described above and deliver secrets inside the VM
after attestation. Give
each guest a dedicated disposable scratch disk. The launcher formats it
under a new encryption key on every boot. It holds only active conversion
files. The snapshotter’s node-local cache holds the committed sealed layers
and encrypted recovery records outside the worker pod. Use the sharing
domain's recovery key and repository across worker restarts.
