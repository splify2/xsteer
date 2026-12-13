#!/bin/sh
# Сборка из корня репозитория. Все выходные файлы остаются локальными.
set -eu
cd "$(dirname "$0")/../.."
(cd contrib/flags && go run .)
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
# Официальный архив сверён с копией https://reqrypt.org/download/WinDivert-2.2.2-A.zip.
divert=WinDivert-2.2.2-A
zip=${WINDIVERT_ZIP:-build/windows/$divert.zip}
if [ ! -f "$zip" ]; then
 curl -fsSL "https://github.com/basil00/WinDivert/releases/download/v2.2.2/$divert.zip" -o "$zip.tmp"
 mv "$zip.tmp" "$zip"
fi
echo "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15  $zip" | sha256sum -c -
python3 -m zipfile -e "$zip" build/windows
(cd "build/windows/$divert" && sha256sum -c - <<'SUMS'
c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2  x64/WinDivert.dll
8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2  x64/WinDivert64.sys
14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628  LICENSE
SUMS
)
if [ -n "${XSTEER_SIGN_CERT:-}${XSTEER_SIGN_KEY:-}" ]; then
 : "${XSTEER_SIGN_CERT:?Задайте путь к сертификату}" "${XSTEER_SIGN_KEY:?Задайте путь к ключу}"
 command -v osslsigncode >/dev/null
elif [ -z "${SIGN_EXE:-}" ]; then
 echo "Предупреждение: сборка без подписи Authenticode" >&2
fi
sign() {
 if [ -n "${XSTEER_SIGN_CERT:-}" ]; then
  tmp=$(mktemp -d "$(dirname "$1")/.sign.XXXXXX")
  trap 'rm -f "$tmp/signed.exe"; rmdir "$tmp"' EXIT
  osslsigncode sign -certs "$XSTEER_SIGN_CERT" -key "$XSTEER_SIGN_KEY" \
   -ts "${XSTEER_TIMESTAMP_URL:-http://timestamp.digicert.com}" -h sha256 \
   -in "$1" -out "$tmp/signed.exe"
  mv "$tmp/signed.exe" "$1"
  rmdir "$tmp"
  trap - EXIT
 elif [ -n "${SIGN_EXE:-}" ]; then "$SIGN_EXE" "$1"; fi
}
for arch in amd64 arm64; do
 export GOARCH="$arch"
 dir="$PWD/build/windows/$arch"
 mkdir -p "$dir"
 go build -trimpath -ldflags "-s -w -H=windowsgui -X main.Build=$build -X main.UpdateKey=${UPDATE_PUBLIC_KEY:-}" -o "$dir/xsteer-gui.exe" ./cmd/xsteer-gui
 go build -trimpath -ldflags "-s -w" -o "$dir/xsteer-service.exe" ./cmd/xsteer-service
 go build -trimpath -ldflags "-s -w -X main.Build=$build -X main.UpdateKey=${UPDATE_PUBLIC_KEY:-}" -o "$dir/xsteer.exe" ./cmd/xsteer
 for app in xsteer-gui xsteer-service xsteer; do sign "$dir/$app.exe"; done
 cp "build/windows/wintun/bin/$arch/wintun.dll" "$dir/"
 cp build/windows/wintun/LICENSE.txt "$dir/Wintun-LICENSE.txt"
 if [ "$arch" = amd64 ]; then
  cp "build/windows/$divert/x64/WinDivert.dll" "build/windows/$divert/x64/WinDivert64.sys" "$dir/"
  cp "build/windows/$divert/LICENSE" "$dir/WinDivert-LICENSE.txt"
 fi
 output="$PWD/dist/xsteer-windows-$arch-setup.exe"
 makensis -V2 "-DARCH=$arch" "-DBUILD=$build" "-DSOURCE=$dir" "-DOUTPUT=$output" packaging/windows/setup.nsi
 sign "$output"
done
(cd dist && sha256sum xsteer-windows-amd64-setup.exe xsteer-windows-arm64-setup.exe > windows.sha256)
