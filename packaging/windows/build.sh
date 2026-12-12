#!/bin/sh
# Сборка из корня репозитория. Все выходные файлы остаются локальными.
set -eu
cd "$(dirname "$0")/../.."
export GOOS=windows CGO_ENABLED=0
build=${BUILD_NUMBER:-0}
case "$build" in *[!0-9]*) echo "Нужен целый номер сборки" >&2; exit 1 ;; esac
mkdir -p build/windows dist
archive=${WINTUN_ZIP:-build/windows/wintun-0.14.1.zip}
if [ ! -f "$archive" ]; then
 curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o "$archive.tmp"
 mv "$archive.tmp" "$archive"
fi
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $archive" | sha256sum -c -
python3 -m zipfile -e "$archive" build/windows
sign() {
 if [ -n "${SIGN_EXE:-}" ]; then "$SIGN_EXE" "$1"; fi
}
for arch in amd64 arm64; do
 export GOARCH="$arch"
 dir="$PWD/build/windows/$arch"
 mkdir -p "$dir"
 go build -trimpath -ldflags "-s -w -H=windowsgui -X main.Build=$build -X main.UpdateKey=${UPDATE_PUBLIC_KEY:-}" -o "$dir/xsteer-gui.exe" ./cmd/xsteer-gui
 go build -trimpath -ldflags "-s -w" -o "$dir/xsteer-service.exe" ./cmd/xsteer-service
 go build -trimpath -ldflags "-s -w" -o "$dir/xsteer.exe" ./cmd/xsteer
 for app in xsteer-gui xsteer-service xsteer; do sign "$dir/$app.exe"; done
 cp "build/windows/wintun/bin/$arch/wintun.dll" "$dir/"
 cp build/windows/wintun/LICENSE.txt "$dir/Wintun-LICENSE.txt"
 output="$PWD/dist/xsteer-windows-$arch-setup.exe"
 makensis -V2 "-DARCH=$arch" "-DBUILD=$build" "-DSOURCE=$dir" "-DOUTPUT=$output" packaging/windows/setup.nsi
 sign "$output"
done
(cd dist && sha256sum xsteer-windows-amd64-setup.exe xsteer-windows-arm64-setup.exe > windows.sha256)
