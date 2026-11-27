# Security

Conceal is a research prototype, not a production or multi-tenant security
product. No release currently carries a security-maintenance guarantee.
Read the [known limitations](docs/status.md) and
[intended threat model](docs/threat-model.md) before evaluating it.

## Reporting a vulnerability

Do not put exploit details, private keys, tokens, decrypted image contents, or
unredacted attestation evidence in a public issue or pull request. Use GitHub's
private vulnerability reporting on this repository if it is enabled. Otherwise,
contact a maintainer privately to agree on a reporting channel before sending
sensitive material. This document does not promise a response or fix deadline.

Include affected component revisions, configuration with secrets removed, the
trust boundary crossed, expected versus actual behavior, and a minimal private
reproducer. Distinguish ordinary-VM fixtures from hardware-attested deployments.

There is no production deployment recommendation implied by a passing test.
The owner must independently approve measurements, publisher policy, worker
and workload roles, source access, and scoped key release.
