# Interoperability examples

These are public structural fixtures, not a deployable image or lab evidence.
No source layer or encrypted backing is supplied. Digests for those absent
objects are illustrative; manifest/config bytes and their digests are consistent.

| File | Schema definition / purpose |
| --- | --- |
| `resolve-request.json` | `#/$defs/resolveRequest` |
| `resolution.json` | `#/$defs/resolution`; metadata/config are standard base64 |
| `prepare-request.json` | `#/$defs/layerRequest`; selected manifest is pinned |
| `descriptor-payload.json` | `#/$defs/layerDescriptor`; exact signed bytes, without a trailing newline |
| `descriptor-envelope.json` | `#/$defs/signedEnvelope`; standard-base64 payload and Ed25519 signature |
| `descriptor-public.pem` | Test-only PKIX Ed25519 public key for the envelope |

Never install this public fixture key as a trusted worker or publisher key.
The signature verifies encoding only; it authenticates no real image or backing.
Verify `UTF8("confidential-snapshotter/layer/v1") || 0x00 || payload_bytes`.
Re-encoding the JSON payload changes the signed message.
