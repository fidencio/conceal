# Development

Conceal is a Linux project. Build and test from the repository root with the Go
version in `go.mod` or newer. Privileged smoke tests need a disposable Linux VM;
unit tests are separate from hardware attestation and workload E2E.

## Common commands

```sh
make build      # Linux binaries in out/
make check      # formatting, vet, and unit tests
make test-race  # unit tests with the race detector
```

Use `GO=/path/to/go` to select a toolchain. The module path is
`github.com/fidencio/conceal`. Existing descriptor-signing and recovery domain
strings are protocol identifiers; renaming the module must not change them.

## Protocol checks

`go test ./cmd/conceal -run TestPublicProtocolExamples` checks the examples in
the [wire contract](../api/README.md).

## Linux smoke test

Run on a disposable Linux VM with root, loop devices, dm-crypt, dm-verity,
EROFS, OverlayFS, containerd 2.3.7, and `mkfs.erofs`, `mkfs.ext4`,
`cryptsetup`, `veritysetup`, `openssl`, `curl`, Go, Python 3, and Skopeo on
the worker's PATH.

```sh
mkdir -p out
go build -o out/conceal ./cmd/conceal
go test -c -o out/local.test ./test
cp test/local-smoke.sh test/local-seal.sh test/local-registry.py out/
install -m 0755 "$(command -v containerd)" out/containerd
sudo bash out/local-smoke.sh out
```

The runner starts an isolated containerd instance on loopback and keeps
logs and fixtures in a private temporary directory. For a separate guest boot
check, see the [preparation VM smoke test](../concealer/README.md#smoke-test).

## Updating containerd

When updating the containerd LTS pin, review the
[EROFS converter copy](../internal/erofs/convert.go) against that release's
`internal/erofsutils` and EROFS differ. Update the source attribution and run
the byte-for-byte parity test with `mkfs.erofs` installed. `make check`
requires the copy's version to match `go.mod`.

## Deployment acceptance

Use the target CRI, TEE, guest builds, and owner policies on a disposable
deployment. Verify the following before relying on a new release.

- Native workloads start with the preparation worker offline. Confidential
  workloads cold-pull through kubelet, reuse the prepared cache, and keep
  writes private. Test worker, registry, and Trustee outages independently.
- Unapproved guests and tampered or missing backing fail closed. See the
  [threat-model checks](threat-model.md#deployment-acceptance) and
  [cross-node policy checks](cross-node-policy.md).
- Cache reuse and cleanup hold across worker replacement, node reboot,
  upgrade, and rollback. Use representative image sizes and pull concurrency.

## Verify registry-backed workloads

Run [the registry test runner](../test/registry-e2e.py) against the actual
Kata RuntimeClass with [measured workload InitData](../integration/README.md#workload-initdata).
Use distinct digest-pinned images for cold pulls. Cover public unsigned,
publisher-signed images and indexes, OCI-encrypted images, and private
registry authorization. Include policy-denial cases and a large image for
cold and warm pulls. The [fixture Dockerfile](../test/registry-fixtures/Dockerfile)
provides a small base for registry fixtures.

```sh
python3 test/registry-e2e.py --help
```
