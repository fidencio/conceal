# EROFS layer format and containerd #12081

Conceal uses the regular containerd EROFS dm-verity layout **inside** the
encrypted layer. Both formats place the superblock after the EROFS data
and the Merkle tree after the padded superblock. The layout uses SHA-256,
format 1 and 4096-byte data and hash blocks. Conceal records the inner root,
salt and data-block count in the signed descriptor. Containerd's
`.dmverity` sidecar uses `roothash` and `hashoffset`. The latter is the
byte offset of the superblock.
[Containerd EROFS documentation](https://github.com/containerd/containerd/blob/v2.3.7/docs/snapshotters/erofs.md)

The outer layer is Conceal-specific. LUKS2 encrypts the inner EROFS payload,
including its superblock and tree. A second dm-verity tree covers the LUKS
header and ciphertext. The PodVM verifies the signed descriptor and opens
the mappings in order.

```text
outer dm-verity → read-only LUKS2 → inner dm-verity → EROFS
```

The original OCI manifest and layer identities remain part of the descriptor.
A publisher's Cosign signature authenticates the source image. The worker
signature binds that source, the layer position, the two roots and the key
scope to the prepared backing. Both nodes can use the same Trustee policy and
guest checks. The outer roots can differ because LUKS sealing uses fresh
randomness. The inner root depends on the exact EROFS bytes.

[Containerd RFC #12081](https://github.com/containerd/containerd/issues/12081)
also proposes kernel-verified root hash signatures for IPE, tar indexes,
OCI referrers, and native EROFS distribution. This format change covers the
regular inner EROFS layer and its inline tree. Kernel signature enforcement,
tar-index mode, registry discovery of prepared layers and lazy pulling
remain separate work.

## Testing the Conceal format

Build the worker, Trustee external signer and Kata reader from matching
sources. The inner verity fields are required by the initial public
descriptor format (`version: 1`). A deployment moving from earlier lab
artifacts needs a fresh cache so the worker can prepare the layers again.
Run the Linux interoperability test with `mkfs.erofs` and `veritysetup` installed.

```sh
go test ./cmd/conceal -run '^TestEROFSVerityContainerdReader$' -v
```

The test uses containerd's dm-verity library to read the new inner payload and
reject a modified block. The [wire contract](../api/README.md#descriptor-and-artifact-profile)
specifies the signed metadata. Run the [local smoke test](development.md)
to exercise both integrity mappings and the overlay mount together.

## Native EROFS roadmap

The native EROFS roadmap builds on containerd's EROFS snapshotter and moves
from node-local preparation to ready-to-mount layers published in registries.
[Containerd RFC #12081](https://github.com/containerd/containerd/issues/12081)

0. **Prepare on each node.** Publishers ship conventional OCI tar.gz layers.
   With reproducible conversion settings, containerd's EROFS differ converts
   each layer and generates its dm-verity Merkle tree deterministically. This
   is the existing baseline.
1. **Discover signed roots.** Keep node-local conversion. A service ahead of
   snapshot preparation uses OCI referrers to discover signatures over the
   expected layer verity roots. Signing tools can generate and attach those
   signatures after the image is published, leaving the original
   manifest and layers intact.
2. **Prefetch preparation artifacts.** Publish the EROFS tar index and
   dm-verity Merkle tree as additional referrers alongside the signatures.
   Containerd can fetch them during the image pull, saving each node from
   regenerating them. These artifacts can also be added after publication.
3. **Publish native signed and encrypted EROFS layers.** Publishers ship
   prepared EROFS layers with dm-verity data and signatures. For confidential
   workloads, Conceal's goal extends the RFC with encryption and key release
   to authorized workload guests. The intended pull path fetches the required
   artifacts directly from the published image without a separate referrer
   lookup. Packaging, signature placement, and encryption are design work.

Conceal's developers estimate that it could take one to two years for native
signed EROFS, with encryption where required, to be widely used enough to
retire Conceal entirely. We look forward to doing so.

A dedicated preparation VM adds operational overhead. Reusing its
prepared layers avoids pulling, unpacking, and preparing the image again
inside every workload VM. Conceal is a temporary bridge for existing OCI
images. Switch to native EROFS as soon as it is broadly adopted by
publishers and runtimes and meets your workload's security requirements,
including signature verification and encryption where required.
