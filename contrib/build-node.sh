#!/bin/sh
# Локальная сборка для Docker без Buildx. Компилятор и доверенные корни берём с хоста.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -m 0700 "$tmp/data"
cp "${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}" "$tmp/ca-certificates.crt"
sed -n '/^FROM scratch/,$p' Dockerfile | sed 's@--from=build @@g;s@COPY /etc/ssl/certs/ca-certificates.crt @COPY ca-certificates.crt @' > "$tmp/Dockerfile"
for arch in "${@:-amd64}"; do
 case "$arch" in amd64|arm64) ;; *) echo "Нужна архитектура amd64 или arm64" >&2; exit 1 ;; esac
 CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$tmp/xnode" ./cmd/xnode
 docker build --network=none --platform "linux/$arch" -t "xsteer-node:$arch" "$tmp"
 test "$(docker image inspect "xsteer-node:$arch" --format '{{.Architecture}}')" = "$arch"
done
