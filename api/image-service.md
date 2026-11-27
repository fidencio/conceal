# Runtime-facing image service

This is the node-facing half of the [component contracts](../docs/contracts.md).
The worker-facing exchange is specified in [README.md](README.md). These are
different interfaces: runtime image IDs and host paths never authorize guest
key release by themselves.

## containerd adapter

Implements Kubernetes CRI v1 ImageService gRPC on a local Unix socket. Use the
CRI protobuf definitions matching the pinned `k8s.io/cri-api` dependency; do not
invent a JSON encoding for that socket.

| Method | Receives | Returns / behavior |
| --- | --- | --- |
| `PullImage` | `ImageSpec` reference/runtime handler, optional CRI auth and sandbox config | For a confidential runtime: prepare and register complete local state, then `ImageRef` equal to the config digest (`sha256:<hex>`). Native requests are forwarded. |
| `ImageStatus` | `ImageSpec` and verbose flag | Backend status only if the selected runtime's backing is ready; otherwise an empty image result. No cold preparation. |
| `ListImages` | Optional CRI filter | Backend catalog, forwarded unchanged; listing is not a per-runtime readiness guarantee. |
| `StreamImages` | CRI streaming request | Backend response stream, forwarded unchanged. |
| `RemoveImage` | `ImageSpec` | Backend removal result; does not promise immediate physical ciphertext reclamation. |
| `ImageFsInfo` | CRI request | Backend filesystem information; complete Conceal accounting remains open work. |

Choose confidential/native behavior from the runtime handler's configured
snapshotter. An empty handler uses the runtime default; the legacy handler
annotation is rejected for confidential routing rather than accepted as an
ambiguous substitute. The reference wrapper uses the node platform. It ignores
CRI auth for confidential registry access: Concealer obtains its own scoped
credentials. All supplied CRI data remains visible to the host.

Malformed confidential references produce `InvalidArgument`; preparation or
registration failures produce `FailedPrecondition`. Native requests retain
the backend's errors. Successful pull is not a running container, an execution
grant, or proof of offline key release. Registration must verify returned OCI
metadata against the requested reference and signed prepared-layer chain.

## CRI-O prepared-image adapter

The experimental adapter uses JSON HTTP `POST /v1` on a private mode-0600 Unix
socket. This is not a standard CRI-O plugin API. The request is an object with
`operation` and, where needed, `image` and `container_id`. Unknown request fields
are rejected. There is no registry-credential field.

| `operation` | Required inputs | Success object |
| --- | --- | --- |
| `pull` | `image` reference | `image` after all required backing is ready |
| `status` | `image` | `image` if locally ready; `{}` if unknown/not ready |
| `list` | none | `images` containing ready entries; field may be omitted when empty |
| `prepare` | `image`, `container_id` | `image` and `mounts`; pins ready backing and allocates/reuses container state |
| `release` | `container_id` | `{}` after release/cleanup; repeated release is allowed |
| `remove` | `image` | `{}` for unknown or successfully removed catalog entry; fails if in use |

`container_id` is exactly 64 lowercase hexadecimal characters. An image can be
looked up by its full ID, stored canonical reference, or stored tag. Image objects:

| Field | Type / meaning |
| --- | --- |
| `id` | Selected manifest's 64 hex characters **without** `sha256:` |
| `reference` | Canonical repository plus `@sha256:<selected manifest hex>` |
| `config` | Parsed original OCI image config; public on the node |
| `size` | Sum of distinct prepared backing file sizes in bytes |
| `tags` | Stored reference strings; may be null when no tag is stored |

`mounts` contains containerd API mount-shaped objects (`type`, `source`,
`options`), passed to the matching Kata Task API integration. The current storage
profile emits read-only `confidential-lower` backing references in top-layer-first
order and a per-container `confidential-upper` reference. They are instructions
for the guest-aware adapter, not filesystems to decrypt/mount on the host. A
replacement using the reference snapshotter must honor its cache/descriptor
layout; otherwise it needs a corresponding storage adapter.

Success is HTTP `200` with a JSON object; optional empty fields are omitted.
Wrong method/path gives `404`; invalid/oversized/unknown-field JSON gives `400`;
operation/state failures give `412` with a plain-text error body. Do not parse
error wording. Only `pull` may contact Concealer. Other operations do not resolve
or fetch missing images. Removing metadata does not imply erasing all cached
backing. Authorization of resources remains in the worker and workload guests.

## Index references

This image service relays the original index ancestry with each prepare request.
The worker validates digest membership and requires the pinned root to match
the requested image. Use matching image-service and worker builds for pinned
index pulls. Validate the workload runtime separately with that reference.
