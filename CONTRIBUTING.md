# Contributing

Conceal is experimental and under heavy development. Read the
[status](docs/status.md), [architecture](ARCHITECTURE.md), and
[threat model](docs/threat-model.md) before changing trust or storage behavior.

Report bugs with the component revisions, runtime and TEE, redacted
configuration, command, expected behavior, and observed behavior. Distinguish
fixtures from attested hardware runs. Never attach credentials, private keys,
tokens, private attestation evidence, or decrypted image contents. Follow
[SECURITY.md](SECURITY.md) for suspected vulnerabilities.

Keep changes small and describe the problem and resulting behavior. Use
`make check` and the relevant [integration tests](docs/development.md); report
what ran, what skipped, and which hardware was used. Update documentation for
changes to behavior, configuration, or limitations. Preserve license notices.

Do not treat planned features or lab exceptions as validated guarantees.
Changes to measured guests, configuration, or policy require a new identity
review; do not weaken policy to make a test pass. Keep the existing standalone
and CVM-in-a-Pod deployments. The Kata-Pod worker belongs in a separate PR.
