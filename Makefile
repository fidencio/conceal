GO ?= go
OUT ?= out
COMMANDS := conceal concealer-launcher concealer-init concealer-device-plugin

.PHONY: build check fmt-check erofs-version-check vet test test-race

build:
	@test "$$($(GO) env GOOS)" = linux || { echo "Build the deployment binaries on Linux, or set GOOS=linux." >&2; exit 1; }
	@mkdir -p "$(OUT)"
	@set -e; for command in $(COMMANDS); do $(GO) build -o "$(OUT)/$$command" "./cmd/$$command"; done

check: fmt-check erofs-version-check vet test

fmt-check:
	@set -e; files="$$("$$($(GO) env GOROOT)/bin/gofmt" -l cmd internal test)"; test -z "$$files" || { printf 'Run gofmt on:\n%s\n' "$$files"; exit 1; }

erofs-version-check:
	@set -e; version="$$($(GO) list -m -f '{{.Version}}' github.com/containerd/containerd/v2)"; \
	grep -Fq "from github.com/containerd/containerd/v2 $$version," internal/erofs/convert.go || { \
	  echo "Review the EROFS converter copy against containerd $$version before upgrading." >&2; exit 1; }

vet:
	$(GO) vet ./...

test:
	CONCEAL_TEST_UNIX_SOCKET=1 $(GO) test ./...

test-race:
	CONCEAL_TEST_UNIX_SOCKET=1 $(GO) test -race ./...
