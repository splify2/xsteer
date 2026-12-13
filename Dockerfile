ARG BUILDPLATFORM=linux/amd64
FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
RUN set -eu; \
    if [ -f vendor/modules.txt ]; then export GOFLAGS=-mod=vendor GOPROXY=off; fi; \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-$(go env GOARCH)} go build \
      -trimpath -ldflags="-s -w" -o /xnode ./cmd/xnode; \
    mkdir -p build/apk

# apk проверяет подписи и распаковывает целевую архитектуру без эмулятора.
FROM --platform=$BUILDPLATFORM alpine:3.21 AS runtime
ARG TARGETARCH
COPY --from=build /src/build/apk /packages
RUN set -eu; \
    case "${TARGETARCH:-$(apk --print-arch)}" in \
      amd64|x86_64) arch=x86_64 ;; arm64|aarch64) arch=aarch64 ;; *) exit 1 ;; \
    esac; \
    if [ -f /packages/$arch/APKINDEX.tar.gz ]; then \
      set -- --no-network --repositories-file /dev/null -X /packages; \
    else set -- --no-cache --repositories-file /dev/null -X https://dl-cdn.alpinelinux.org/alpine/v3.21/main; fi; \
    apk --arch "$arch" --keys-dir /usr/share/apk/keys --root /runtime --initdb "$@" \
      add --no-scripts iproute2-minimal iproute2-tc nftables iptables ca-certificates-bundle; \
    rm -rf /runtime/dev && mkdir -m 0700 /runtime/data

COPY --from=build /xnode /runtime/xnode

FROM scratch
COPY --from=runtime /runtime/ /
ENV TMPDIR=/data PATH=/usr/sbin:/usr/bin:/sbin:/bin
VOLUME ["/data"]
EXPOSE 80/tcp 443/tcp 8443/tcp 8443/udp
HEALTHCHECK --interval=10s --timeout=4s --retries=3 --start-period=20s CMD ["/xnode","healthcheck"]
ENTRYPOINT ["/xnode"]
