# Concealer arm64 fixture

This deploys one normal QEMU/KVM preparation VM on each labeled arm64
workload node. The launcher listens only on the node's loopback address and
forwards TCP into the VM. The guest terminates TLS. The node-local CRI image
wrapper uses `-prepare-url https://127.0.0.1:35802`. The launcher uses QEMU's
user-mode networking for registry egress. There is no shared service or store.

## Stage the launcher and guest

Build the launcher on arm64 and import it into the Kubernetes node's
containerd image store. This example uses stock containerd. For K3s, use
`sudo k3s ctr` in place of `sudo ctr`.

```sh
docker build -t localhost/concealer-fixture:0.0.0 concealer/daemonset
docker save localhost/concealer-fixture:0.0.0 | sudo ctr -n k8s.io images import -
```

The manifest sets `imagePullPolicy: Never` so the launcher is available
before the confidential image endpoint serves its first pull. The CRI wrapper
reports this preloaded image through its native path. Use a node
whose default runtime is the native Linux container runtime and which
provides `/dev/kvm`. The namespace must admit privileged host-networked pods.

On each selected node, provision these files under
`/var/lib/concealer-fixture`:

- `vmlinux`, the compatible arm64 guest kernel.
- `guest.cpio.gz`, built as described in the [VM smoke test](../README.md).
  Start from this directory's [example config](config.example.json). The
  guest uses address `10.0.2.15`, gateway `10.0.2.2`, and DNS at
  `10.0.2.3`. Set the registry to a name reachable both from the guest and
  from the node. The sample registry address is for a registry fixture on
  the node's loopback, which the guest sees at `10.0.2.2`.
- `worker-ca.crt`, the public CA for the HTTPS worker in the guest. Its
  server certificate must cover the node-side address `127.0.0.1`. Give the
  wrapper the same CA and the Ed25519 worker public key for descriptor
  verification. The public CA also serves the DaemonSet's readiness check.

```sh
kubectl label node NODE concealer-fixture=enabled
kubectl apply -f concealer/daemonset/daemonset.yaml
kubectl rollout status daemonset/concealer-fixture
```

The manifest uses a disposable 1 GiB sparse disk in a disk-backed
`emptyDir` for the fixture. The guest opens scratch under a fresh encryption
key on boot and initializes the full disk before it becomes ready. For
large images, size the scratch disk, pod ephemeral storage request and
limit, and volume limit together. Budget roughly 12 MiB of guest memory
per GiB of scratch plus fixed overhead and worker memory. Set
`VM_MEMORY_MIB`, the pod memory limit, and the startup probe allowance
for that disk size. The node needs separate disk
space for the sealed snapshotter cache. Replacing a launcher interrupts active
preparation on its node. Cached images remain locally ready.

This is the fixture deployment. It boots an ordinary VM with test keys from
the guest image. A production deployment also needs a measured guest image,
hardware-backed confidential virtualization, guest-side attested key
provisioning, and authenticated preparation requests.
