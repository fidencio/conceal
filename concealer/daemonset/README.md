# Concealer

**Experimental; not production-ready or multi-tenant.** This Pod launches a
standalone CVM through QEMU under the native runtime. It is not a worker
application running inside a Kata PodVM; that deployment is separate work.
See [status and limitations](../../docs/status.md) and
[worker deployment checks](../README.md#validate-the-worker-deployment).

Concealer runs a node-local preparation worker in a confidential VM. Its
DaemonSet runs QEMU as UID 65532 in a host-networked pod and requests one
TEE VM slot. The worker serves HTTPS on host loopback. The guest formats
transient scratch on each start. Select the TEE profile and validate its hardware,
firmware, guest measurements, and key-release policy for your deployment.

This guide uses CoCo guest-components with Trustee. Worker authority can use
Trustee, Vault, or OpenBao; provision the corresponding scoped policy.

Other integrations can follow the same
[security and runtime requirements](../../ARCHITECTURE.md#integration-scope).

See the [Helm values reference](values.md) for all chart options and a
two-slot large-image profile. The [arm64 fixture deployment](fixture.md)
exercises an ordinary QEMU guest.

## Build and configure

Build the shared launcher on an amd64 builder from the repository root.
Put `vmlinuz`, `guest.cpio.gz`, `OVMF.inteltdx.fd`, and `OVMF.amdsev.fd`
in `concealer/daemonset/image/`. Use the
[Concealer kernel recipe](../README.md#guest-image) to add the scratch targets
to the Kata kernel config for both TDX and SNP. The guest also needs
`dm-crypt`, `dm-integrity`, and ext4. The attested initramfs contains the worker, CDH, scratch
setup, and an attestation agent built with both attesters. The Dockerfile
defaults to Ubuntu's `qemu-system-x86` and checks both guest objects and
user-mode networking in the packaged QEMU filesystem.

```sh
docker build --platform linux/amd64 \
  --build-arg BASE_IMAGE="$APPROVED_QEMU_BASE" \
  --build-arg GO_IMAGE="$APPROVED_GO_BASE" \
  --build-arg FIRMWARE=both \
  -f concealer/daemonset/image/Dockerfile -t localhost/concealer:0.0.0 .
```

Set both base image variables to reviewed digest references. Verify
publisher provenance for the kernel, firmware, guest build inputs, and
published launcher image before recording the deployment digests.
The launcher verifies the kernel, base initramfs, and the firmware selected
by the `tee` profile against `boot.*SHA256` before boot. Set `image` to the
published OCI digest.
These checks catch deployment drift. Trustee verifies the actual measured
guest independently of the launcher.

Podman can run the same build command. For a node-local image, import a
Docker-format image archive into containerd and set `imagePullPolicy: Never`.

Publish the image or import it by digest into the `k8s.io` image store on
the selected nodes. Label the intended nodes with `conceal.io/concealer=true`.

### Capacity and device access

Kata/KRAB's NodeFeatureRule maps two NFD `cpu.security` attributes to
extended resources for scheduling. Each Concealer pod requests one unit
from the same pool as the corresponding Kata/KRAB workloads.

| TEE | NFD attribute | Node extended resource |
| --- | --- | --- |
| Intel TDX | `tdx.total_keys` | `tdx.intel.com/keys` |
| AMD SEV-SNP | `sev.encrypted_state_ids` | `sev-snp.amd.com/esids` |

Inspect what the node currently advertises with
`kubectl get node "$NODE" -o json | jq '.status.allocatable'`.
NFD publishes capacity through NodeFeatureRule. The chart creates the
`concealer` RuntimeClass with the existing `runc` CRI handler and deploys
one device plugin pod on each selected node. A single `conceal.io/kvm`
allocation grants read/write access to `/dev/kvm` and, in the SNP profile,
`/dev/sev`. The plugin has its own DaemonSet and can register with kubelet
before the worker is scheduled. An existing `runc` handler needs no
containerd drop-in or restart. [Kubernetes device plugins](https://kubernetes.io/docs/concepts/extend-kubernetes/compute-storage-net/device-plugins/)

Build the plugin image from the repository root and publish it to a
registry accessible to the selected nodes, or import it on each lab node.

```sh
docker build -f concealer/daemonset/Dockerfile.device-plugin \
  -t localhost/concealer-device-plugin:0.0.0 .
```

Set `devices.plugin.image` to the resulting image reference. Use a digest
when deploying a reviewed build. The plugin image contains a single static
binary. It uses only Unix sockets for kubelet registration and allocation,
mounts the required device files read-only for health checks, and receives
no service account token. The node needs to permit plugin access to the
kubelet device-plugin directory under its SELinux policy, where applicable.

Use disjoint node selectors for releases that deploy the built-in plugin.
Give each release a distinct `runtimeClassName`, since RuntimeClasses are
cluster-scoped. Set `devices.plugin.enabled: false` and
`devices.kvmResourceName` if a cluster-managed plugin already advertises a
resource that grants access to all devices required by the selected profile.

TDX also needs an operational QGS socket in a dedicated host directory.
The pod mounts that directory read-only. Configure
`devices.supplementalGroups` for the host devices or QGS group IDs where
needed. The launcher checks these paths before starting QEMU.

### One worker per node

The chart requests one `conceal.io/worker-slot` per pod. By default a
NodeFeatureRule advertises capacity one on nodes where NFD detects TDX or
SNP. Set `singleton.manageNodeFeatureRule: false` if the cluster already
publishes this same resource. The slot is separate from TDX KeyIDs or SNP
ESIDs. Concealer leaves one fewer hardware slot available to Kata/KRAB
workloads while its VM is running. Kata workload pods use their own
RuntimeClasses and never request the Concealer worker slot.

The chart installs a cluster-wide ValidatingAdmissionPolicy and binding
for its RuntimeClass. Every newly
created pod using the class needs a worker slot request and must use the
default scheduler. The policy rejects a preassigned `spec.nodeName`.
Keep pod binding privileges limited to the scheduler.

The DaemonSet uses `maxSurge: 0`. Each launcher also takes a kernel file
lock on the same node-local inode at `/var/lib/concealer-worker.lock`.
Kubelet creates the file and mounts it read-only. The lock remains held
in QEMU if the pod object disappears before the process exits. A
replacement waits through normal container restart backoff until QEMU
releases the lock. Keep the file on a local filesystem, leave the inode in
place while a worker is running, and permit file access and locking in
the node's SELinux policy where applicable. Kata's QEMU never opens the
lock file. Both VMs can open `/dev/kvm` on the same node.

### AMD SEV-SNP profile

Use the shared image with stateless AMDSEV OVMF and set
`boot.firmwareSHA256` to the digest of `OVMF.amdsev.fd`. For an SNP-only
image, use `--build-arg FIRMWARE=OVMF.amdsev.fd`. Set the following in your
node-specific values and use the CPU address parameters for the target
host. [AMD SEV-SNP guest launch](https://github.com/AMDEPYC/sev-certify/blob/main/docs/getting-started-user-guide-for-sev.md#guest-launch)

```yaml
tee:
  snp:
    resourceName: sev-snp.amd.com/esids
    cbitpos: 51
    reducedPhysBits: 1
```

The device plugin supplies both `/dev/kvm` and `/dev/sev` in one
allocation. Use a separate Trustee reference set for SNP. Verify non-debug SNP evidence
and enroll the approved measured direct boot, including kernel, initramfs,
and command line. Run the preparation smoke test before enabling the
profile for workloads.

### Launcher and guest access

The launcher image contains the static launcher, QEMU and the libraries
and data it needs, the boot artifacts, and the CA bundle passed into
the guest. Its root filesystem is read-only, all Linux capabilities are
dropped, and the runtime's default seccomp profile applies. The launcher
supports startup and an HTTPS health probe. The smoke verifier runs on the
node outside the pod.

QEMU runs without a serial console, display, or monitor. The measured
initramfs also suppresses output from the worker, attestation, scratch,
and network services. Host operators still see launch errors, boot hashes,
resource usage, and network metadata. They control availability. Trustee
must verify non-debug TDX evidence and approve the exact boot measurements
before releasing guest secrets.

Keep the DaemonSet in a namespace with restricted access to pod mutations,
pods/exec, pods/attach, pods/portforward, and pods/ephemeralcontainers. These
controls belong to cluster RBAC and admission. The image has no shell,
package manager, or generic diagnostic tools. The worker listener is on host
loopback and uses server TLS. Treat access to it as separately governed by
the node and worker access policy.

The Helm values carry public trust roots, service endpoints, resource names,
and worker settings. The launcher appends them to the measured initramfs
and logs its SHA-256. The same guest settings and image generate the same
initramfs on restart. Trustee releases resources to the measured guest.
The guest generates its TLS private key in memory, and the owner’s worker authority
signs its short-lived certificate and its layer descriptors.

`values.example.yaml` uses a small 1 GiB scratch disk, the lab endpoints and a source policy limited to the fixture repository. The fixture allows an unsigned source. To require a publisher signature, configure the [worker source policy](../../docs/source-signatures.md) in addition to registry TLS and exact owner digest grants. Use a dedicated source scope and a digest-pinned smoke fixture.

Configure the [Trustee-only worker authority](#use-trustee-as-the-worker-authority)
and save its recovery resource URI in `trustee-values.yaml`. The KBS plugin
must be configured for this deployment’s sharing domain before rollout.

```sh
helm upgrade --install concealer ./chart -n conceal-tdx-test \
  -f values.example.yaml -f verified-artifacts.yaml -f owner-grants.yaml \
  -f trustee-values.yaml \
  --set-file keyBroker.trustee.caPEM=/path/to/trustee.crt \
  --set-file registry.caPEM=/path/to/registry-ca.crt \
  --set-file workerAuthority.trustee.signingPublicKeyPEM=/path/to/descriptor.pub \
  --set-file tls.caPEM=/path/to/worker-ca.crt \
  --set-file worker.authorization.clientCAPEM=/path/to/client-ca.crt
```

Use a dedicated worker PKI issuer trusted by the launcher and ImageService.
The worker requests a certificate for `127.0.0.1`. A parallel lab rollout
needs a separate node with a free Concealer worker slot.

Record the approved launcher image and boot artifact digests in
`verified-artifacts.yaml` using the following keys.

```yaml
image: registry.example/concealer@sha256:<verified-launcher-image-digest>
boot:
  kernelSHA256: "<verified-vmlinuz-sha256>"
  initramfsSHA256: "<verified-base-initramfs-sha256>"
  firmwareSHA256: "<verified-ovmf-sha256>"
```

## Source network policy

The production worker routes the manifest, config, and layer requests
through one verified HTTPS client policy. Skopeo remains available to the
standalone fixtures. The source registry is configured by
`registry.authority`. The worker accepts a token challenge only at a
configured `registry.network.tokenURLs` HTTPS URL, including its exact
path. For blob redirects, list the verified HTTPS storage origins in
`registry.network.storageOrigins`. The worker strips authorization,
cookies, and referer headers before contacting storage. Token and
manifest redirects are refused. An empty list allows neither external
token requests nor storage redirects.

```yaml
registry:
  authority: registry.example
  network:
    tokenURLs: ["https://login.registry.example/token"]
    storageOrigins: ["https://objects.registry.example"]
```

Use the origin advertised by the approved registry for token and blob
traffic. For Docker Hub, `registry.authority: docker.io` uses
`registry-1.docker.io` for registry requests. Configure the token URL and
any storage origins separately. When using an outbound proxy, the guest
still verifies the endpoint certificate and applies the same destination
policy. Keep registry credentials repository-scoped and revoke them at
the registry when retiring a worker.

## Capacity for large images

The default profile provides 8 vCPUs, 16 GiB of guest memory, and 512 GiB of
authenticated scratch. Size scratch by the largest expanded layer. During
conversion, an uncompressed tar and its EROFS output can coexist. During
sealing, the EROFS output and sealed image can coexist. For a single layer
that expands to 200 GiB, 512 GiB leaves room for two layer-sized files and
filesystem overhead. A 200 GB registry download can expand beyond this
budget. The default allows three active preparations with a per-layer limit
of 80 GiB.
The node's separate sealed cache must hold all layers you intend to keep.

The DaemonSet requests 24 GiB of memory and 544 GiB of ephemeral storage.
The scratch integrity metadata uses roughly 12 MiB of guest memory per GiB
of scratch, about 6 GiB at the default size. Budget node disk separately
for the sealed cache and other workloads.

Concealer formats ext4 over a transient device-mapper snapshot with a zero
origin. The guest allocates encrypted backing chunks as it writes them and
keeps the snapshot map and authentication tags in private memory. A fresh
boot discards the map and creates a new scratch key. A scratch setup failure
or timeout powers off the guest so Kubernetes can restart the launcher. The
example lab values keep fixture boots and smoke tests small.

## Concurrent image pulls

`worker.maxConcurrentPreparations` controls how many layer preparations
the worker accepts at once. The kata-deploy chart uses the same limit for
the CRI ImageService. Its slots are shared across pulls through that
service, including layers within one image. Shared layers are deduplicated
and the image is registered only after every layer is ready. Set
`snapshotter.conceal.layerParallelism` to throttle the CRI service
independently or to configure it for an external worker.

Each worker slot covers preparation, response streaming, and scratch
cleanup. Before raising concurrency, size scratch for all active slots
and reserve host Pod memory above guest RAM for QEMU and buffered
scratch I/O. Use the [capacity settings](values.md#vm-storage-and-startup)
to size and validate the memory headroom.

Kubelet can keep serializing image pulls while the CRI service prepares
layers of one image concurrently. If you also want kubelet to pull
different images concurrently, set `serializeImagePulls: false` and
`maxParallelImagePulls` in the
[kubelet image pull options](https://kubernetes.io/docs/concepts/containers/images/#serial-and-parallel-image-pulls).
The kubelet limit applies to both native and confidential images.
`worker.maxConcurrentResolutions` limits concurrent metadata requests
independently. Full resolution slots or preparation queues return HTTP 503.
The worker allows 45 seconds for resolution, 30 seconds to wait for a
preparation slot, and 30 seconds for each response write to make progress.
Registry response headers and body reads also have a 30-second stall
limit. These deadlines apply to individual reads and writes, so large
transfers can continue while they make progress.

`worker.maxLayerBytes` caps both compressed and expanded bytes per layer.
Before conversion the worker also checks tar paths and total logical size,
including sparse members. Set the limit to fit the intended images and
reserve scratch for at least two copies per active slot. Size guest
scratch for all active slots. With 512 GiB of scratch, reserve
one slot for a layer that expands to 200 GiB. For two simultaneous layers
of that size, start with 1 TiB of scratch and about 12 GiB of guest memory
just for scratch integrity metadata. Increase guest RAM, pod resources,
and startup timeouts together. The node also needs bandwidth for the
registry and storage operations running in parallel.

## Trusted execution environment

Select one profile under `tee` for each release. For TDX, set
`tee.tdx.qgsDirectory` to the host directory containing `qgs.socket`,
usually `/var/run/tdx-qgs`. The launcher sees it at `/run/tdx-qgs` in the
pod. For SNP, use the [AMD SEV-SNP profile](#amd-sev-snp-profile).

Before rollout, verify that selected nodes advertise both
`conceal.io/worker-slot` with capacity one and the corresponding shared
TEE resource. Verify that Kata's RuntimeClass accounts for the same TEE
resource. On Linux nodes with TDX misc-controller accounting,
`/sys/fs/cgroup/misc.capacity` and `misc.current` report the kernel's
capacity and current usage. Reserve capacity for any unmanaged VMs when
choosing what to advertise to Kubernetes. [Linux misc controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#misc)

### TDX attestation prerequisites

- **Node**. Enable Intel TDX in firmware and use a kernel with TDX KVM
  support. Run QGS with its Intel quote-generation dependencies and
  provisioning collateral available. The node's security policy must permit
  QEMU to open KVM and connect to the QGS Unix socket. [Intel host setup](https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/05/host_os_setup/)
- **Launcher pod**. QEMU needs `/dev/kvm`, matching TDX firmware, a TDX-capable
  QEMU build, scratch backing, and the QGS socket. The `tee.tdx` chart mounts
  the socket directory read-only. QEMU forwards the guest quote request over
  that socket. SGX device access and collateral retrieval belong to QGS and
  the verifier. [QEMU TDX support](https://www.qemu.org/docs/master/system/i386/tdx.html) · [QEMU quote-generation socket](https://www.qemu.org/docs/master/system/invocation.html)
- **Guest and Trustee**. The guest kernel and attestation agent must support
  TDX quote generation. Package the attestation agent and CDH in the
  initramfs, and give the guest a network path to Trustee with the expected
  TLS CA. Trustee verifies the quote and authorizes the measured guest to
  fetch its worker identity and layer keys. [Linux TDX guest API](https://kernel.org/doc/html/next/virt/coco/tdx-guest.html)

The launch preflight checks that KVM opens and the QGS socket exists.
A successful fresh-layer smoke test on a TDX node also checks the key release
path. A socket file alone gives no evidence of successful quote generation.

## Key broker

Configure the CoCo Trustee key broker directly under `keyBroker.trustee.*` with
its endpoint, CA, repository, and resource URIs.

## Attestation enrollment

Start the Helm release without `--wait` so Trustee can receive evidence while
the Pod is unready. Compare the verifier's evidence with the owner's approved
reference values for that build, TEE and configuration before enrolling it.
Require the intended TCB and non-debug guest in the deny-by-default policy.
Keep preparation and workload grants distinct. Re-evaluate the measurements
when the guest configuration changes. Use a Trustee endpoint reachable from
the VM. The lab port-forward is a development transport.

The readiness probe checks the worker's HTTPS certificate and preparation
API response. The guest opens that listener after mounting protected scratch
and provisioning its TLS identity and recovery key. If Trustee is unavailable
or denies access pending enrollment, the guest retries worker startup with
backoff and keeps the scratch mount. The pod stays unready until authorization
succeeds. The launcher process exits when QEMU exits, which lets Kubernetes
restart a stopped VM.

## Worker authorization

Build the launcher and guest binaries from the same revision. Each measured
worker serves one Trustee key repository, which defines its layer sharing
domain. The image owner provides a client CA and exact repository and digest
grants. Use separate worker policies and key repositories for separate
sharing domains.

Example `owner-grants.yaml` with a single client and manifest:

```yaml
worker:
  authorization:
    grants:
      - clientSPKISHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        repository: "10.0.2.2:35801/smoke/image"
        digests:
          - "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

Compute the lowercase public-key fingerprint for the intended client:

```sh
openssl x509 -in client.crt -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -r
```

Configure the node ImageService with `-prepare-client-cert`,
`-prepare-client-key`, and `-prepare-ca` pointing at the trusted worker CA. Use a client certificate with the TLS client authentication
purpose. Keep its private key out of Helm values and restrict the node file
to the ImageService identity. A node administrator can use any grant bound
to that node's key. Issue grants accordingly.

Pull confidential images by digest. For an OCI index, grant both the index
digest and each selected manifest or nested index the worker may follow.
The worker checks the caller's grant before registry access and checks
every index traversal before fetching the next object. Cached-layer
revalidation uses the same authorization as a fresh preparation. Fully
staged digest-pinned images remain usable offline. Trustee and the workload
guest still enforce access to their layer keys and plaintext. Updating
grants changes the measured initramfs. Enroll the approved measurements
before rollout and retire old measurements and their credentials.

## Use Trustee as the worker authority

This profile requires a KBS build with the `concealer-worker` plugin. It also
uses the existing CoCo Attestation Agent and CDH APIs in the measured guest.

Configure the KBS plugin for the same sharing domain as
`keyBroker.trustee.keyRepository`. The files in this example are paths inside
the owner’s KBS deployment. Use distinct Ed25519 descriptor and CA signing
keys and mount them read-only for KBS.

```toml
[[plugins]]
name = "concealer-worker"

[plugins.repositories.conceal-tdx]
descriptor_key = "/run/secrets/concealer/descriptor.key"
ca_certificate = "/run/secrets/concealer/worker-ca.crt"
ca_key = "/run/secrets/concealer/worker-ca.key"
```

Configure the recovery resource under `workerAuthority.trustee`.

```yaml
workerAuthority:
  trustee:
    recoveryKeyURI: kbs:///conceal-tdx/worker-identity/recovery
```

Pass the descriptor signer’s public key with
`--set-file workerAuthority.trustee.signingPublicKeyPEM=/path/to/descriptor.pub`.
Pass the issuing CA with `--set-file tls.caPEM=/path/to/worker-ca.crt`. Configure
the node ImageService with the same worker CA and descriptor public key.

Add a deny-by-default `allow_concealer_worker` rule to the existing KBS
resource policy. This example assumes that `measured_concealer_for_domain`
already checks the verified, non-debug evidence against the approved worker
measurements for this domain. Use the existing `allow` rule to grant the
worker’s distinct recovery resource and layer key resources.

```rego
default allow_concealer_worker := false

allow_concealer_worker if {
    data.plugin == "concealer-worker"
    [repo, operation] := data["resource-path"]
    repo == "conceal-tdx"
    operation in {"authorize", "sign", "certificate"}
    measured_concealer_for_domain
}
```

Enroll the measurements for this profile and run the same fresh-layer
smoke test described below. To test revocation, remove the worker’s grant
from `allow_concealer_worker` during the established TLS session. Confirm
the worker cannot resolve images, prepare layers, or recover cached layers.
Test signing and certificate renewal denial at KBS as well.

## Use Vault as the worker authority

For the Vault profile, create `vault-values.yaml` with the
endpoint and resource names for your deployment.

```yaml
workerAuthority:
  vault:
    url: https://10.0.2.2:8200
    tokenURI: kbs:///conceal-tdx/worker-identity/vault-token
    recoveryKeyURI: kbs:///conceal-tdx/worker-identity/recovery
    transitSignPath: transit/sign/concealer
    pkiSignPath: pki/sign/concealer
```

```sh
helm upgrade --install concealer ./chart -n conceal-tdx-test \
  -f values.example.yaml -f verified-artifacts.yaml -f owner-grants.yaml \
  -f vault-values.yaml \
  --set-file keyBroker.trustee.caPEM=/path/to/trustee.crt \
  --set-file registry.caPEM=/path/to/registry-ca.crt \
  --set-file workerAuthority.vault.caPEM=/path/to/vault-https-ca.crt \
  --set-file workerAuthority.vault.signingPublicKeyPEM=/path/to/transit-ed25519.pub \
  --set-file tls.caPEM=/path/to/worker-ca.crt \
  --set-file worker.authorization.clientCAPEM=/path/to/client-ca.crt
```

## Use OpenBao as the worker authority

Configure an OpenBao Transit Ed25519 key and a dedicated PKI role as described
below. Store the scoped OpenBao token and the separate recovery key as Trustee
resources. Keep their values out of Helm. Create `openbao-values.yaml` with the
OpenBao endpoint as seen by the guest and the resource names for your deployment.
[OpenBao Transit](https://openbao.org/docs/secrets/transit/) · [OpenBao PKI](https://openbao.org/docs/secrets/pki/)

```yaml
workerAuthority:
  openbao:
    url: https://10.0.2.2:8200
    tokenURI: kbs:///conceal-tdx/worker-identity/openbao-token
    recoveryKeyURI: kbs:///conceal-tdx/worker-identity/recovery
    transitSignPath: transit/sign/concealer
    pkiSignPath: pki/sign/concealer
```

Render the profile with your verified artifacts, owner grants, and public trust
inputs before rollout. Enroll the verified measurements for the resulting guest
configuration before granting it the token or recovery key.

```sh
helm template concealer ./chart -n conceal-tdx-test \
  -f values.example.yaml -f verified-artifacts.yaml -f owner-grants.yaml \
  -f openbao-values.yaml \
  --set-file keyBroker.trustee.caPEM=/path/to/trustee.crt \
  --set-file registry.caPEM=/path/to/registry-ca.crt \
  --set-file workerAuthority.openbao.caPEM=/path/to/openbao-https-ca.crt \
  --set-file workerAuthority.openbao.signingPublicKeyPEM=/path/to/transit-ed25519.pub \
  --set-file tls.caPEM=/path/to/worker-ca.crt \
  --set-file worker.authorization.clientCAPEM=/path/to/client-ca.crt
```

## Worker signing and revocation

The selected Vault or OpenBao server provides worker certificate issuance,
descriptor signing, and live authorization. Run it under owner control.
Configure a non-exportable Ed25519 Transit key for the sharing domain, and authorize only the named Transit `sign`
path. Configure a dedicated server PKI role for the name `concealer` and
loopback IP SAN `127.0.0.1`, with `key_type=ed25519` and a maximum
TTL of ten minutes. Allow the
worker to sign its CSR using that role. Supply the authority HTTPS CA, the
Transit public key, and the worker PKI CA through Helm. A key rotation
requires updating the trusted descriptor verifier. [Vault Transit signing](https://developer.hashicorp.com/vault/api-docs/secret/transit#sign-data) · [Vault PKI CSR signing](https://developer.hashicorp.com/vault/api-docs/secret/pki#sign-certificate)

Put a revocable token in the Trustee resource named by
`workerAuthority.vault.tokenURI` or `workerAuthority.openbao.tokenURI`. Grant the token permission to call
`sys/capabilities-self` and update only the two configured signing endpoints. Give each worker
authorization generation a distinct token. Scope Trustee release of that
token to the approved worker identity for that generation. Give the token an
owner-managed lifetime and replace the Trustee resource when rotating it.
Use a separate random 32-byte Trustee resource for the selected provider’s
`recoveryKeyURI` per sharing domain. Keep that resource stable across signer
rotations to retain authenticated recovery records. [Vault capabilities API](https://developer.hashicorp.com/vault/api-docs/system/capabilities-self)

The worker checks the current Transit capability before registry access and
sends each new descriptor to Transit for signing. Revoke the token at the
authority or remove its Transit capability to deny new worker operations, including
on an established client TLS connection. Denial also applies when the
worker cannot reach the authority. For private registries, issue
repository-scoped credentials with expiry enforced at the registry, or use
credentials the registry can revoke. Revoke them there for prompt
termination of source access. In-flight reads can otherwise finish within
the registry credential lifetime.

The worker fetches registry credentials per request and exposes them to
guest tools through a sealed anonymous memory file. It also checks that
guest swap is disabled and disables worker core dumps. The host cache holds
sealed layers and encrypted recovery records. Public materials and resource
names can be included in measured input.

## Smoke test

Run this fresh-layer check for the provisioned worker identity. Then run the
[worker deployment checks](../README.md#validate-the-worker-deployment)
and the [CRI workload checks](../../docs/development.md#deployment-acceptance)
under the intended node and guest configuration.

Create a JSON request for a small pinned fixture with the four required fields:

| Field | Value |
| --- | --- |
| `image` | Digest-pinned image reference. |
| `manifest` | OCI manifest digest. |
| `layer` | Layer digest from the manifest. |
| `chain_id` | Layer chain ID. For a single-layer image, use its DiffID from the image configuration. |

Wait for the rollout and export the release's public settings from its
mounted ConfigMap.

```sh
ns=conceal-tdx-test
kubectl -n "$ns" rollout status ds/concealer --timeout=75m
settings=$(kubectl -n "$ns" get ds concealer \
  -o 'jsonpath={.spec.template.spec.volumes[?(@.name=="settings")].configMap.name}')
kubectl -n "$ns" get configmap "$settings" -o 'jsonpath={.data.settings\.json}' > settings.json
```

On each selected node, run the verifier with Python 3 and OpenSSL available.
It verifies that requests without a client certificate and requests for an
ungranted digest are denied. It then submits a fresh layer request with the
approved identity and verifies the descriptor signature, Trustee key
reference, and sealed blob digest.

```sh
./smoke.sh settings.json fixture-request.json worker.pub client.crt client.key
```

Expect `CONCEALER_SMOKE_OK` on each node. To check pod replacement, replace
one lab pod, wait for the rollout, and repeat the smoke check on its node.
The replacement should log the same initramfs SHA-256.

For the live revocation check, append `--revocation-test` on an isolated
lab release. The verifier prepares a layer and holds its TLS connection
open. Follow the prompt to revoke the worker’s authority and any source
registry credential. Continue the verifier within two minutes to retain the
original TLS connection. Expect `CONCEALER_REVOCATION_OK` and check the
authority and registry audit logs for denied access. Leave the VM running
during the test.

For the TDX attestation denial check, use a second eligible lab node or
stop the approved lab worker before starting the variant on the same node.
Modify one measured guest input, such as
`worker.maxConcurrentPreparations`. Do not enroll that variant. Confirm in
Trustee that its quote reaches the verifier and the worker identity resource
requests are denied. The variant must stay unready. Delete it, restore the
approved worker if it was stopped, and repeat its smoke test.

## Rollouts after enrollment

Each pod revision mounts a read-only, immutable ConfigMap named from the
settings digest. Keep the previous image and its Trustee references available
until the new revision passes the layer smoke test. Use Helm's rollback on
readiness failure for upgrades whose measurements have already been enrolled.
For an upgrade that becomes ready and then fails the layer smoke test, use
`helm rollback concealer PREVIOUS_REVISION -n conceal-tdx-test --wait`. Helm
rollback restores the image and configuration. Trustee policy is managed
separately.

## Verify node reboot independence

Concealer should use an ordinary host runtime and a launcher image available
through the native image path. Configure the chart’s `runtimeHandler` for
ordinary host containers. The native CRI image proxy must
start without waiting for Concealer, QGS, or Trustee. Only cold confidential
pulls require a live preparation worker.

1. On the lab node, record `cat /proc/sys/kernel/random/boot_id`. Hold the
   preparation DaemonSet off that node by removing its opt-in label. Confirm
   the worker port is free.
2. Reboot the lab node, then run this check from the node with its normal
   kubeconfig. Choose a native probe image from an available registry,
   preferably one the node has never pulled.

   ```sh
   ./boot-check.sh NODE PREVIOUS_BOOT_ID registry.k8s.io/pause:3.10.2 35802
   ```

   The check waits for kubelet to report the new Linux boot ID and Ready
   condition. It creates a native pod with `imagePullPolicy: Always` and
   verifies the preparation worker port is still offline. Expect
   `CONCEALER_BOOT_INDEPENDENCE_OK`.
3. Restore the Concealer opt-in label. Make sure Trustee is reachable after
   reboot, then run the [smoke test](#smoke-test) to confirm that fresh layer
   preparation recovers. A test port-forward must be re-established after a
   reboot. A persistent Trustee endpoint avoids that manual step.

A registry-offline test exercises cached confidential pulls. This reboot
check exercises kubelet startup and native image routing while the
preparation worker is unavailable.

## Guest networking

The chart defaults to IPv4. Add the [optional IPv6 network](values.md#guest-networking-and-outbound-proxy)
for IPv6 connections from the guest to Trustee, a source registry, or a
proxy. Worker probes and the node ImageService continue to use IPv4 loopback.
Guest networking changes are measured, so check the new Trustee reference
before rollout.

## HTTP proxies

Configure outbound traffic for the guest through the optional Helm values:

```yaml
proxy:
  httpProxy: http://proxy.example.com:3128
  httpsProxy: http://proxy.example.com:3128
  noProxy: ["10.0.2.2", "trustee.example.internal", ".svc"]
```

Concealer writes both uppercase and lowercase proxy variables for the guest
attestation-agent and preparation worker. The worker's CDH and registry
subprocesses inherit them. The guest environment always includes loopback
bypasses when proxy settings are present. Add the exact Trustee and registry
hostnames or IPs to `noProxy` when they should be reached directly. For the
existing Lima or TDX lab endpoints reached via SLIRP, add `10.0.2.2` to
`noProxy` if outbound proxying is enabled.

The proxy URLs accept HTTP(S) origins without embedded credentials. Certificate
validation remains enabled. The proxy configuration is part of the initramfs
when present, so changing it can require new Trustee measurements. An unset
proxy produces the same guest configuration as before this option.

The node's Conceal CRI ImageService contacts `https://127.0.0.1:<vm.hostPort>`
directly. Keep `127.0.0.1,localhost,::1` in the node service's existing
`NO_PROXY` and `no_proxy` values. Set its `-prepare-url` to the chart's
host port and keep the worker CA and signing public key in the node service
configuration. Configure the node's container runtime separately if it needs
a proxy to pull the launcher image before the pod starts.
