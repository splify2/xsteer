#!/bin/sh
# Кэш APK и vendor готовятся вне сборщика. Целевые бинарники не запускаются.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist build/apk
tmp=$(mktemp -d)
container=
cleanup() {
    if [ -n "$container" ]; then docker rm -v "$container" >/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
platform=linux/$(go env GOHOSTARCH)
base=https://dl-cdn.alpinelinux.org/alpine/v3.21/main
offline=${OFFLINE:-0}
if [ "$offline" = 1 ]; then export GOPROXY=off GOTOOLCHAIN=local; fi
if [ ! -f vendor/modules.txt ]; then
    if [ -d vendor ]; then echo "Неполный vendor" >&2; exit 1; fi
    go mod vendor -o "$tmp/vendor"
    mv "$tmp/vendor" vendor
    trap 'mv vendor "$tmp/vendor"; cleanup' EXIT
fi
for img in golang:1.25-bookworm alpine:3.21; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
        [ "$offline" != 1 ] || { echo "Нет локального $img" >&2; exit 1; }
        docker pull "$img"
    fi
done
if [ "$#" = 0 ]; then set -- amd64 arm64; fi
for arch do
    case "$arch" in
        amd64) apk=x86_64 ;;
        arm64) apk=aarch64 ;;
        *) echo "Нужна архитектура amd64 или arm64" >&2; exit 1 ;;
    esac
    cache="build/apk/$apk"
    if [ "$offline" != 1 ]; then
        mkdir -p "$cache"
        curl -fsSL --retry 3 "$base/$apk/APKINDEX.tar.gz" -o "$cache/APKINDEX.tar.gz"
        packages=$(docker run --rm --network none --pull never -v "$PWD/build/apk:/packages:ro" alpine:3.21 \
            apk --keys-dir /usr/share/apk/keys --arch "$apk" --repositories-file /dev/null -X /packages \
            fetch --recursive --simulate --url iproute2-minimal iproute2-tc nftables iptables ca-certificates-bundle)
        for file in $packages; do
            name=${file##*/}
            [ -s "$cache/$name" ] || curl -fsSL --retry 3 "$base/$apk/$name" -o "$cache/$name.tmp"
            if [ -f "$cache/$name.tmp" ]; then mv "$cache/$name.tmp" "$cache/$name"; fi
        done
    fi
    tag="xsteer-node:${TAG_PREFIX:-}$arch"
    if [ "linux/$arch" != "$platform" ] && ! docker buildx version >/dev/null 2>&1; then
        # Старый Docker проверяет платформу даже у промежуточного COPY.
        # Собираем rootfs нативно, финальный слой из того же Dockerfile отдельно.
        image=$(docker build --network=none --pull=false --target runtime -q \
            --build-arg "BUILDPLATFORM=$platform" --build-arg "TARGETARCH=$arch" .)
        container=$(docker create "$image")
        mkdir "$tmp/rootfs"
        docker cp "$container:/runtime/." - > "$tmp/runtime.tar"
        tar --exclude=./dev --no-same-owner -xf "$tmp/runtime.tar" -C "$tmp/rootfs"
        rm "$tmp/runtime.tar"
        docker rm -v "$container" >/dev/null
        container=
        sed -n '/^FROM scratch/,$p' Dockerfile | sed 's@COPY --from=runtime /runtime/ /@COPY rootfs/ /@' > "$tmp/Dockerfile"
        docker build --network=none --platform "linux/$arch" -t "$tag" "$tmp"
    else
        docker build --network=none --pull=false --platform "linux/$arch" \
          --build-arg "BUILDPLATFORM=$platform" --build-arg "TARGETARCH=$arch" -t "$tag" .
    fi
    test "$(docker image inspect "$tag" --format '{{.Architecture}}')" = "$arch"
    docker save -o "dist/xsteer-node-$arch.tar" "$tag"
    (cd dist && sha256sum "xsteer-node-$arch.tar" > "xsteer-node-$arch.tar.sha256")
    tar -czf "dist/xsteer-node-$arch-install.tar.gz" install.sh compose.yaml compose.off.yaml \
        -C dist "xsteer-node-$arch.tar" "xsteer-node-$arch.tar.sha256"
    (cd dist && sha256sum "xsteer-node-$arch-install.tar.gz" > "xsteer-node-$arch-install.tar.gz.sha256")
done
