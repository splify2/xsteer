#!/usr/bin/env bash
# Проверяем реальный Compose без портов хоста, NAT и публичного ACME.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
archive=$(realpath "${1:-dist/xsteer-node-$(go env GOHOSTARCH).tar}")
tmp=$(mktemp -d)
export XNODE_HOME="$tmp/state" XNODE_PROJECT="xnode-test-${tmp##*.}"
XNODE_PROJECT=${XNODE_PROJECT,,}
export XNODE_DIRECTORY=off
cp install.sh compose.off.yaml "$tmp/"
sed 's/network_mode: host/network_mode: none/;s/interval: 10s/interval: 2s/;s/start_period: 20s/start_period: 4s/;s/stop_grace_period: 30s/stop_grace_period: 3s/' compose.yaml > "$tmp/compose.yaml"
compose() {
    docker compose -p "$XNODE_PROJECT" --env-file "$XNODE_HOME/node.env" \
      -f "$tmp/compose.yaml" -f "$tmp/compose.off.yaml" "$@"
}
cleanup() {
    if [[ -f "$XNODE_HOME/node.env" ]]; then compose down -v >/dev/null; fi
    docker image rm "$XNODE_PROJECT:bad" "$XNODE_PROJECT:new" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT
"$tmp/install.sh" --ip 127.0.0.1 --domain example --egress off --image "$archive" 2>&1 |
    sed 's/\(Первичный пароль администратора\).*/\1 [скрыт]/' > "$tmp/result" || { cat "$tmp/result"; exit 1; }
grep -q 'Первичный пароль' "$tmp/result"
grep -q 'https://127.0.0.1/' "$tmp/result"
initial=$(compose ps -q xnode)
base=$(docker inspect -f '{{.Config.Image}}' "$initial")
volume=$(docker inspect -f '{{(index .Mounts 0).Name}}' "$initial")
echo 'Установка из архива и проверка панели прошли'
printf 'FROM %s\nLABEL version=new\n' "$base" | docker build --network none -t "$XNODE_PROJECT:new" - >/dev/null
"$tmp/install.sh" --update "$XNODE_PROJECT:new"
expected=$(docker image inspect -f '{{.Id}}' "$XNODE_PROJECT:new")
test "$(docker inspect -f '{{.Image}}' "$(compose ps -q xnode)")" = "$expected"
printf 'FROM %s\nENTRYPOINT ["/bin/busybox","sleep","300"]\n' "$base" | docker build --network none -t "$XNODE_PROJECT:bad" - >/dev/null
if "$tmp/install.sh" --update "$XNODE_PROJECT:bad"; then exit 1; fi
id=$(compose ps -q xnode)
test "$(docker inspect -f '{{.State.Health.Status}}' "$id")" = healthy
test "$(docker inspect -f '{{.Image}}' "$id")" = "$expected"
test "$(docker inspect -f '{{(index .Mounts 0).Name}}' "$id")" = "$volume"
if docker logs "$id" 2>&1 | grep -q 'Первичный пароль'; then exit 1; fi
echo 'Обновление, отказ healthcheck и откат с прежним томом прошли'
