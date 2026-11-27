# Conceal integration guide

Use this source combination to build Concealer, the Kata runtime and guest,
and either the containerd or CRI-O path. The matching Trustee branch supplies
on-demand layer keys and the Concealer worker-authority plugin.

See [release images and one Helm install](install.md) for the combined
kata-deploy and Concealer release.

The [version manifest](versions.json) records the exact commits for a
release rebuild and the base commits for applying the integration patches
independently. Pin the Conceal commit containing that manifest for
reproducible builds.

| Component | Source |
| --- | --- |
| Conceal and Concealer | [Conceal main](https://github.com/fidencio/conceal) |
| Kata runtime-rs and guest agent | [Kata topic/conceal](https://github.com/fidencio/kata-containers/tree/topic/conceal) |
| CRI-O adapter | [CRI-O topic/conceal](https://github.com/fidencio/cri-o/tree/topic/conceal) |
| CoCo Attestation Agent and CDH | [guest-components topic/conceal](https://github.com/fidencio/guest-components/tree/topic/conceal) |
| Trustee KBS | [Trustee topic/conceal](https://github.com/fidencio/trustee/tree/topic/conceal) |
| containerd | Stock upstream 2.3.7; no fork required |

## Get the sources

Run from the root of the selected Conceal checkout to create a fresh
workspace with the same component commits used for release builds.

```sh
python3 integration/get-sources.py --release /path/to/new/conceal-sources
```

For an independent patch build, omit `--release`. Add
`--publisher-verification` to include the Kata and CDH changes for
[publisher verification in the workload PodVM](../docs/source-signatures.md#workload-podvm-verification).

## Build and deploy

1. Pick the TEE, target node OS and CRI path. Build `cmd/conceal` and
   the preparation guest from this checkout. Deploy the worker as a
   [standalone CVM](../concealer/README.md) or as a
   [native-runtime Pod that launches the CVM](../concealer/daemonset/README.md).
   Keep both separate from the Kata workload PodVM.
2. Build the Kata runtime-rs shim and guest agent from the pinned Kata
   checkout. Build the agent with `USE_DEVMAPPER=yes`. Package the matching
   agent, CoCo pause bundle, `cryptsetup`, and ext4 tools into a guest image with
   device-mapper, dm-verity, dm-crypt, EROFS, and OverlayFS support. Include the
   shared libraries needed by GNU-linked binaries. See the branch's
   `docs/how-to/how-to-use-erofs-snapshotter-with-kata.md` for policy and keys.
3. Build and deploy Trustee for the selected attestation backend. Its branch's
   `kbs/docs/config.md` documents `plugins.confidential_layer_keys` and
   `concealer-worker`. Provision separate owner-controlled derivation roots,
   descriptor signing keys, and CA signing keys. Configure measured worker
   grants for authorization, signing, and certificate issuance, plus separate
   workload grants for layer-key release. Keep those secrets outside source
   control and outside the node. Package compatible CoCo Attestation Agent and
   CDH builds for the selected TEE in both guest roles. Compare each guest's
   attestation evidence against the owner's approved references before granting
   access. Record which software and policy revisions produced those values.
4. Provide [measured workload InitData](#workload-initdata) with the descriptor
   public key, authorized image manifests, and the approved `key_repository`.
   Enable `allow_builtin_pause` for the guest-resident pause path. Configure
   Kata with `shared_fs = "none"`. Keep numeric UID/GID, strict supplemental
   groups, and empty OCI image volume declarations for this integration.
5. Wire the selected CRI path as shown below. Enable
   `RuntimeClassInImageCriApi` in kubelet, match the RuntimeClass handler
   to the installed runtime config, and provision the node client certificate,
   worker TLS CA and descriptor verification key. Use separate cache roots
   per sharing domain and one owner per cache database.

| CRI path | Wiring to verify |
| --- | --- |
| [containerd](../docs/containerd.md) | Stock 2.3.7 uses the Conceal proxy snapshotter and CRI image wrapper. Kubelet keeps containerd's runtime endpoint and uses the wrapper for images. The workload handler uses the Kata shim sandboxer. Preload the public host pause-image record for deployments that need offline startup. |
| [CRI-O](../docs/crio.md) | Use the pinned adapter, its handler-specific prepared-image socket, and `runtime_pull_image = false`. The retained infra task uses the guest pause bundle. See the CRI-O guide for current limits. |

## Workload InitData

Put the confidential rootfs policy JSON in the `confidential-rootfs.json`
entry under `[data]` in the owner-approved Kata InitData TOML. Keep the
JSON and its workload digests out of the guest rootfs and build inputs.
Use AA and CDH configuration for the owner's Trustee endpoint. The PodVM
reads the policy from InitData at boot and requires it for Conceal storage.

Save the owner policy as `confidential-rootfs.json`. This example authorizes
one platform manifest and the guest-resident pause container. Substitute the
workload manifest digest and the descriptor signing public key.

```json
{
  "manifests": [
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ],
  "public_key": "<base64 of the raw 32-byte Ed25519 public key>",
  "key_repository": "model-v1",
  "allow_builtin_pause": true
}
```

| Field | What to set |
| --- | --- |
| `manifests` | One or more approved, digest-pinned OCI manifests. For an OCI index, list the selected platform manifest digest. |
| `public_key` | Standard Base64 of the raw 32-byte Ed25519 key for the Conceal descriptor signer. Use the same key trusted by the node image service. |
| `key_repository` | The Trustee repository generation authorized for this deployment. The guest checks each descriptor's key URI against this repository and the layer DiffID. |
| `allow_builtin_pause` | Defaults to `false`. Set it to `true` for the guest-resident pause path. The allowance applies only to the sandbox container with the built-in pause rootfs. |

The [PodVM publisher verification guide](../docs/source-signatures.md#workload-podvm-verification)
shows the additional fields for requiring Cosign or explicitly allowing
unsigned workloads alongside signed ones. The Conceal descriptor key
and the publisher trust policy are configured separately.

The following command assembles the deployment input from owner-provided
files. Include only public configuration and resource references.

```sh
python3 - confidential-rootfs.json aa.toml cdh.toml policy.rego > workload-initdata.toml <<'PY'
import json
import sys
from pathlib import Path

print('version = "0.1.0"\nalgorithm = "sha384"\n\n[data]')
for filename in sys.argv[1:]:
    path = Path(filename)
    print(f'{json.dumps(path.name)} = {json.dumps(path.read_text(encoding="utf-8"), ensure_ascii=False)}')
PY
```

Attach the gzip-compressed, standard-base64 TOML as the Pod annotation
`io.katacontainers.config.hypervisor.cc_init_data`. Configure Trustee to require
the approved guest measurements and the InitData binding for workload key
release. A single InitData document can authorize multiple pinned images.
An exact-match Trustee policy needs to approve the new digest when any
part of that document changes. Restrict key release to the intended
repository and resources.
