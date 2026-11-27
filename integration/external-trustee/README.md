# Concealer external Trustee plugin

Conceal owns the plugin and its key material. Trustee uses its existing
external gRPC interface to authorize worker operations. A small optional
KBS routing patch delegates specific resource reads to that plugin after
attestation and resource policy evaluation. It keeps existing guest
`kbs:///` URIs and the standard encrypted KBS response.

Fetch the pinned upstream Trustee source with
`python3 integration/get-sources.py --kata-deploy --external-trustee /path/to/sources`
and build KBS with `external-plugin` enabled. The change is confined to
KBS. Use the normal attestation service and RVPS for the selected TEE.

## Configure the broker

Add the following to the owner's KBS configuration. Keep the existing
`resource` plugin for stored secrets such as the worker recovery key.

```toml
[external_resource_routes.model-v1]
confidential-layer = "concealer"

[[plugins]]
name = "external"
backends = [
  { name = "concealer", endpoint = "https://127.0.0.1:50051", ca_cert_path = "/run/trust/concealer-plugin-ca.pem" },
]
```

The delegation applies to GET of `model-v1/confidential-layer/<DiffID>`.
Trustee evaluates the original `resource` request and encrypts the derived
key to the attested guest. Writes to that delegated scope are denied.
The internal dispatch path cannot be called through the external HTTP API.
Unconfigured repository/type pairs continue through the resource backend.

Use the same deny-by-default KBS resource policy for the two guest roles.
Grant worker operations only to the approved preparation measurements, and
only for the intended repository and operation. Match `data.plugin ==
"external"` and `data["resource-path"] == ["concealer", repo, operation]`.
Grant `resource` only for each role's approved key URIs, with recovery and
source credentials scoped as in the
[cross-node policy](../../docs/cross-node-policy.md). The
[policy fixture](../../test/policy/cross-node.rego) uses synthetic identities.

## Run the external plugin

Use the Conceal image with the argument
`-trustee-external-plugin-config=/run/conceal/plugin.json`.
Run it alongside KBS in the owner-operated KBS Pod with a private loopback
endpoint. Mount only the public CA into KBS. Mount the plugin TLS key,
descriptor signing key, worker CA key and derivation root only into the plugin.
Keep this endpoint private because KBS is responsible for authenticating
guest callers. Configure a TLS certificate that covers the configured
loopback address. Protect the Pod and its storage as owner trust infrastructure.

```json
{
  "listen": "127.0.0.1:50051",
  "tlsCertificate": "/run/secrets/plugin.crt",
  "tlsKey": "/run/secrets/plugin.key",
  "repositories": {
    "model-v1": {
      "descriptorKey": "/run/secrets/descriptor.key",
      "caCertificate": "/run/secrets/worker-ca.crt",
      "caKey": "/run/secrets/worker-ca.key",
      "layerKeyRoot": "/run/secrets/model-v1-root"
    }
  }
}
```

The two signing keys must be distinct Ed25519 keys. The root is exactly
32 raw random bytes, stable across plugin replicas and restarts. The
plugin uses the same derivation as the original integration for a given
root, repository generation and DiffID. Move the existing root securely
to retain access to already-derived keys. Changing a root requires a
new repository generation and fresh sealed artifacts.

In the worker values set `workerAuthority.trustee.externalPlugin: concealer`.
Keep the existing recovery URI, descriptor public key, and Trustee and
worker TLS trust settings. Standalone configuration uses the same
`externalPlugin` field in `worker-trustee.json`.

A stock KBS can use the external worker operations with pre-provisioned
layer keys. On-demand layer keys through standard CDH resource URIs need
the routing patch. Validate both roles against actual attestation,
including requests on expired or revoked policy, direct-route denial,
and read-only delegation. Keep evidence outside the repository.
