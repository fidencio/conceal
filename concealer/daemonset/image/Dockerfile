# SPDX-License-Identifier: Apache-2.0
ARG BASE_IMAGE
ARG GO_IMAGE=golang:1.27.4
FROM ${GO_IMAGE} AS launcher
WORKDIR /src
COPY go.mod ./
COPY internal/registryaccess/ internal/registryaccess/
COPY internal/workeraccess/ internal/workeraccess/
COPY internal/workertrustee/ internal/workertrustee/
COPY internal/workervault/ internal/workervault/
COPY cmd/concealer-launcher/ cmd/concealer-launcher/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /concealer ./cmd/concealer-launcher

FROM ${BASE_IMAGE} AS qemu
ARG QEMU_PACKAGE=qemu-system-x86
ARG FIRMWARE=OVMF.inteltdx.fd
RUN apt-get update \
    && apt-get install -y --no-install-recommends "${QEMU_PACKAGE}" ca-certificates
RUN set -eu; \
    qemu=/usr/bin/qemu-system-x86_64; \
    install -D "$qemu" "/rootfs$qemu"; \
    ldd "$qemu" > /tmp/qemu-libs; \
    awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' /tmp/qemu-libs > /tmp/qemu-paths; \
    while read -r path; do install -D "$path" "/rootfs$path"; done < /tmp/qemu-paths; \
    install -D -m 0644 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    install -D -m 0644 /usr/share/qemu/linuxboot_dma.bin /rootfs/usr/share/qemu/linuxboot_dma.bin; \
    if [ -f /usr/share/qemu/kvmvapic.bin ]; then \
        install -D -m 0644 /usr/share/qemu/kvmvapic.bin /rootfs/usr/share/qemu/kvmvapic.bin; \
    fi; \
    for module in /usr/lib/*/qemu/net-slirp.so; do \
        [ -f "$module" ] || continue; \
        install -D -m 0644 "$module" "/rootfs$module"; \
        ldd "$module" > /tmp/qemu-libs; \
        awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' /tmp/qemu-libs > /tmp/qemu-paths; \
        while read -r path; do install -D "$path" "/rootfs$path"; done < /tmp/qemu-paths; \
    done; \
    chroot /rootfs "$qemu" -object help > /tmp/qemu-objects; \
    chroot /rootfs "$qemu" -netdev help > /tmp/qemu-netdevs 2>&1; \
    case "$FIRMWARE" in \
        both) grep -w tdx-guest /tmp/qemu-objects && grep -w sev-snp-guest /tmp/qemu-objects ;; \
        OVMF.inteltdx.fd) grep -w tdx-guest /tmp/qemu-objects ;; \
        OVMF.amdsev.fd) grep -w sev-snp-guest /tmp/qemu-objects ;; \
        *) exit 1 ;; \
    esac; \
    grep -w user /tmp/qemu-netdevs

COPY concealer/daemonset/image/vmlinuz concealer/daemonset/image/guest.cpio.gz concealer/daemonset/image/OVMF.*.fd /artifacts/
RUN set -eu; \
    case "$FIRMWARE" in \
        both) set -- OVMF.inteltdx.fd OVMF.amdsev.fd ;; \
        OVMF.inteltdx.fd|OVMF.amdsev.fd) set -- "$FIRMWARE" ;; \
        *) exit 1 ;; \
    esac; \
    cd /artifacts; \
    for file in vmlinuz guest.cpio.gz "$@"; do test -s "$file"; done; \
    install -d /rootfs/usr/share/conceal; \
    install -m 0444 vmlinuz guest.cpio.gz "$@" /rootfs/usr/share/conceal/

FROM scratch
COPY --from=qemu /rootfs/ /
COPY --from=launcher /concealer /usr/local/bin/concealer
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/concealer"]
