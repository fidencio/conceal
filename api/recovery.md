# Reference recovery encoding

Optional compatibility detail for independently implemented Concealer workers
that must reopen existing reference-worker records. The node only stores and
returns these opaque bytes. This is not a request for the node to decrypt them.

Use a separate, owner-provisioned 32-byte recovery root and the exact repository
generation string. Keep both consistent between authorized replacement workers.
Do not use the node identity or ciphertext digest as the recovery key scope.

1. HKDF-SHA-256 derives 64 bytes with input key material = recovery root,
   salt = UTF-8 repository generation, and info = UTF-8
   `confidential-snapshotter/recovery/v1` (no trailing NUL).
2. The first 32 bytes are the recovery-ID HMAC key; the remaining 32 bytes are
   the AES-256-GCM key.
3. The recovery ID is `sha256:` followed by lowercase hex HMAC-SHA-256 over
   UTF-8 `sha256:<DiffID hex>`. This is a digest-shaped opaque handle, not the
   public DiffID or a hash of the ciphertext.
4. Plaintext is JSON with `descriptor` = standard base64 of the signed-envelope
   JSON and `media_type` = the source layer's OCI media type. JSON formatting is
   unrestricted before encryption; the embedded descriptor bytes remain exact.
5. AES-256-GCM uses a fresh random 12-byte nonce and a 16-byte tag, with UTF-8
   recovery-ID string as associated data. Stored bytes are
   `nonce || ciphertext || tag`, matching Go's `NewGCMWithRandomNonce` layout.
   Never derive a deterministic nonce from the layer identity.

The request's `recovery` field wraps those bytes in standard padded base64;
the fresh-response header wraps them in unpadded base64url. The current record
limit is 8 KiB. Authenticate before parsing/trusting fields, verify descriptor
geometry and identity, and reject mismatched DiffID, backing or key reference.
The reference authority-backed path can rely on the authenticated recovery
record without requiring the original signing key to remain current. It must
still obtain current authorization and a new signature for a rebound descriptor.

Fixture mode derives its root from the local Ed25519 signing seed. That is a
test convenience, not the production provisioning contract.
