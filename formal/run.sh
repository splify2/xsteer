#!/bin/sh
set -eu
cd "$(dirname "$0")"
tool=${PROVERIF:-proverif}
command -v "$tool" >/dev/null || { echo "Для запуска нужен ProVerif" >&2; exit 127; }
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/*.pv; rmdir "$tmp"' EXIT
for model in base kem ik
do
 case "$model" in
 base) leak='' ;;
 kem) leak='out(net,kemvalue);' ;;
 ik) leak='phase 1; out(net,ck);' ;;
 esac
 sed -e "/LEAK_[IR]/c\\ $leak" xsteer.pv > "$tmp/$model.pv"
 echo "=== $model ==="
 "$tool" "$tmp/$model.pv"
done
