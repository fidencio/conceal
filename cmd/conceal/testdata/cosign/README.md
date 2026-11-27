# Cosign interoperability vector

Public test material generated with upstream Cosign v3.1.6. No private key is
retained in this repository. The payload binds `registry.example/signed` to
SHA-256 of the bytes `cosign interoperability`.

The payload was emitted by `cosign generate` for that digest, then signed with:

```sh
COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix publisher
cosign generate registry.example/signed@sha256:79d727c0acb9be9990365f8c510b0160ab597461d3c59572dd15a46f0d707a81 > payload.json
COSIGN_PASSWORD='' cosign sign-blob --key publisher.key \
  --tlog-upload=false --use-signing-config=false --new-bundle-format=false \
  --output-signature payload.sig payload.json
```

The legacy-format flags are deprecated by Cosign v3.1.6; this vector covers that
supported format specifically. The public key and signature vary when regenerated.
