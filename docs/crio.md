# CRI-O integration

Conceal is a confidential snapshotter for containerd that also provides an
experimental integration path for CRI-O. The prepared-image service reuses
the Concealer worker, sealed cache, snapshot metadata, and signed
layer descriptors. It requires a matching CRI-O adapter and Conceal-capable
Kata Containers shim and guest; it is not a stock CRI-O plugin interface.

Start this checkout's binary with `-prepared-socket` to serve the experimental
CRI-O adapter API instead of the containerd CRI wrapper or snapshot RPC:

```sh
conceal -prepared-socket /run/conceal/prepared.sock \
  -root /var/lib/conceal \
  -prepare-url https://worker.example.com/prepare \
  -prepare-ca /etc/conceal/worker-ca.crt \
  -prepare-client-cert /etc/conceal/client.crt \
  -prepare-client-key /etc/conceal/client.key \
  -worker-public-key /etc/conceal/worker.pub
```

Provision a private socket directory, the Concealer TLS CA, and an authorized
client certificate and key. Both runtime frontends use the same TLS transport
and the current worker authorization and signing path. The service owns
the cache metadata database exclusively. No containerd daemon is required.

The matching CRI-O branch adds `prepared_image_socket` to a VM runtime handler.
That handler uses `runtime_pull_image = false`. Its retained infra task uses
the guest-resident CoCo pause bundle; no Sandbox API lifecycle is required.
Enable kubelet's `RuntimeClassInImageCriApi` so image requests include the
runtime handler. The existing containerd mode is unchanged.

For the matching adapter, see [CRI-O's Conceal branch](https://github.com/fidencio/cri-o/tree/topic/conceal)
and its [configuration and test guide](https://github.com/fidencio/cri-o/blob/topic/conceal/docs/conceal.md).
The guest policy must explicitly authorize its built-in pause path with
`allow_builtin_pause`, using the accompanying common Kata agent-policy fix.
Configure Kata with `shared_fs = "none"`; regular generated files use the
existing agent RPC copy path.

## Experimental local contract

Requests are JSON POSTs to `/v1` over the mode-0600 Unix socket. This is a
prototype integration contract, not an established CRI-O plugin API.

| Operation | Inputs | Result |
| --- | --- | --- |
| `pull` | `image` | Prepare, verify, and durably register an image |
| `status` | `image` | Local readiness, OCI config, pinned reference, and sealed size |
| `list` | none | Ready image inventory |
| `prepare` | `image`, `container_id` | Pin local lowers and allocate/recover a private upper |
| `release` | `container_id` | Release the pin, snapshot, and unused upper |
| `remove` | `image` | Remove unused catalog metadata; retain cached lower backing |

`container_id` must be 64 lowercase hexadecimal characters. Full image IDs,
the stored digest-pinned reference, and stored tags are accepted. Image IDs use
the selected manifest digest without the `sha256:` prefix, so descriptors for
different manifests do not become ambiguous through config-ID deduplication.
Only `pull` contacts the preparation worker. A ready digest-pinned reference can
complete `pull` from local state while the worker and registry are offline.
Other operations never fall back to fetching or unpacking source layers.

Catalog records and container pins live under `prepared-images` and
`prepared-containers`. The existing sealed blob, recovery record, descriptor,
and snapshot formats are reused. Multiple runtime handlers may share one
service/cache. Separate sharing domains require separate services and roots.

## Validation and limits

The CRI-O branch includes a runnable local smoke test using an isolated CRI-O
and recording Task API shim. It covers cold pull, inventory, readiness
separation, service restart, offline creation/start, missing backing, unavailable
service, in-use removal, and upper cleanup. The harness opens the recorded
backing through real dm-verity/LUKS/EROFS/OverlayFS mappings to check whiteouts,
tamper rejection, and write isolation.

The recording test does not boot a VM. The matching CRI-O branch also provides
`test/conceal-kata-smoke.sh`, which has been run with two real ARM64 QEMU/KVM
guests, the Conceal shim/agent, and `shared_fs = "none"`. The guest policy
explicitly enables `allow_builtin_pause` using the common agent fix for the
built-in CoCo pause bundle. The registry and worker are offline during
execution. CRI exec verifies sealed image files,
whiteouts, and write isolation; distinct kernel boot IDs prove separate guests.
The current runner requires host upper placeholders to remain unallocated
after guest writes, and checks absence of virtio-fs/9p devices and mounts.
The earlier real-guest result used the previous encrypted disk upper; rerun
the updated runner with the new memory-upper Kata payload. Generated regular files use Kata's existing agent RPC copy path.

The real-guest test uses fixture keys, not attestation. Its private shim mount
namespace selects the test profile; installed host profiles are unchanged.
Hardware attestation and Trustee policy tests remain required.

The first adapter accepts numeric user/group settings with strict supplemental
groups and no image VOLUME declarations. It uses worker-provisioned registry
credentials rather than accepting explicit CRI credentials. CRI-O conservatively
rejects source-signature requirements it cannot enforce.

Further work includes complete filesystem accounting and lower-cache GC,
running-container recovery, user namespaces, image volumes and account lookup,
repository alias handling, index cache hits, tag-specific removal, transactional
catalog updates, and agreement on the external API. CRI-O still allocates native
container bookkeeping and a placeholder writable layer without image contents.
