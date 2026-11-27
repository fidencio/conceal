# Cross-node policy sharing

**Open requirement:** the same policy document must authorize the same approved
image through two independently attested workers on different nodes. This needs
end-to-end validation. It does not require byte-identical ciphertext or provide
multi-tenant isolation.

## Identity and policy

The shared Trustee key-release rule uses the attested guest's approved identity
and role, repository generation, and source-layer DiffID. **It does not pin a
dm-verity root.** The worker authority signs a descriptor that binds both the
outer ciphertext root and the inner EROFS root to the approved OCI image and
ordered layer. Kata checks the signed outer root before opening LUKS and mounts
the decrypted EROFS layer through a second dm-verity mapping.

| Value or check | Node A | Node B |
| --- | --- | --- |
| Approved source image and layer DiffID | Same pinned image, DiffID `D` | Same pinned image, DiffID `D` |
| Trustee layer resource | `repository/confidential-layer/D` | `repository/confidential-layer/D` |
| Outer dm-verity root of independently prepared backing | `R_A` | `R_B` |
| Kata verification | Authenticate descriptor and image and layer identity, then enforce both dm-verity roots | Same rules, with B's descriptor and backing |

Both nodes can use the same Trustee policy and the same Kata verification rules
even when `R_A` and `R_B` differ. A policy that pins a literal root would require
both nodes to use the same sealed artifact or explicitly list both roots.
dm-verity protects the concrete backing. The trusted worker is responsible
for converting source content correctly.

The current worker addresses layer keys by sharing repository/generation and
the uncompressed source-layer DiffID:

```text
kbs:///<repository-generation>/confidential-layer/<DiffID hex>
```

The matched Trustee derivation extension uses the repository, owner-controlled
root, and DiffID, rather than a node name or ciphertext hash. Stored keys at the
same URI are another provisioning option. Stable key naming is a building block,
not proof that worker enrollment, signing, recovery, and workload key release
all accept both nodes under the intended policy.

Independent LUKS preparation introduces randomness; EROFS conversion is not
currently configured for byte reproducibility. Each worker therefore signs its
own backing digest and verity roots. A shared policy must authorize the source,
worker/workload roles, and repository generation without accidentally requiring
one node's artifact hash. Each artifact's signed roots must still be checked in
the guest. Do not solve this by allowing arbitrary workers, images, or resources.

## Acceptance checks

1. Use two distinct nodes and worker attestation sessions, the same pinned source
   and platform, and independent empty caches. Record the unchanged policy digest.
2. Resolve and prepare through both workers. Compare the selected manifest,
   config, ordered source layers, DiffIDs, and key resource URIs. Verify each
   descriptor and backing independently; ciphertext equality is not required.
3. Start an authorized workload on each node under that same policy, including
   actual key release. Both roles need the approved layer secret. Check that
   a workload cannot get the worker recovery resource or use the worker
   authority, and that each role is denied keys outside its scope.
4. Deny an unapproved worker measurement, workload, source, and repository. Revoke
   future access and check denial on both nodes, including existing connections.
5. Exercise worker replacement and cached recovery without broadening policy.
   Keep derivation roots consistent across KBS replicas and stable within a
   generation; rotate the generation explicitly when changing them.

Run `opa test test/policy` from the repository root to exercise the pinned
Trustee rule names and request paths with synthetic identities. The fixture
grants two workers the same authority and scopes layer release to an exact
repository and DiffID. The Go authority test exercises separate sessions and
signed artifact identities. Deployment testing still needs verified claims
from both nodes and an actual workload key release under one policy. Keep
operational evidence outside the repository.
