#!/bin/sh
# Проверяем панель и клиент на петле в сетевом пространстве ноды.
# Порты наружу не публикуются. Пароль не проходит через argv и файлы.
set -eu
cd "$(dirname "$0")/.."
image=${1:-xsteer-node:$(go env GOHOSTARCH)}
image_id=$(docker image inspect -f '{{.Id}}' "$image")
tmp=$(mktemp -d)
container=
project="xnode-join-$(basename "$tmp" | tr '[:upper:].' '[:lower:]-')"
replica() {
    docker compose -p "$project" --env-file "$tmp/state/node.env" -f "$tmp/compose.yaml" -f "$tmp/compose.off.yaml" "$@"
}
cleanup() {
    if [ -f "$tmp/state/node.env" ]; then replica down -v >/dev/null; fi
    if [ -n "$container" ]; then
        docker stop "$container" >/dev/null && docker rm -v "$container" >/dev/null
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export CGO_ENABLED=0 GOOS=linux
go build -o "$tmp/check" ./contrib/nodetest
go build -o "$tmp/xsteer" ./cmd/xsteer
chmod 755 "$tmp"
container=$(docker run --pull never -d --network none --read-only --cap-drop ALL --cap-add NET_BIND_SERVICE \
    --security-opt no-new-privileges -e XNODE_IP=127.0.0.1 -e XNODE_DIRECTORY=off "$image")
wait_start() {
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ "$(docker logs "$container" 2>&1 | grep -c 'Запущены хаб')" -eq "$1" ]; then return 0; fi
        sleep 1
    done
    echo "Нода не запустилась" >&2
    exit 1
}
wait_start 1
docker exec "$container" /xnode healthcheck
probe() {
    docker logs "$container" 2>&1 | awk '/Первичный пароль/{pw=$NF} /Отпечаток резервного сертификата/{pin=$NF} END {print pin,pw}' |
        docker run --pull never --rm -i --network "container:$container" --read-only --cap-drop ALL \
        --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 \
        -v "$tmp:/probe:ro" --entrypoint /probe/check "$image" "$@"
}
probe
docker restart "$container" >/dev/null
wait_start 2
docker exec "$container" /xnode healthcheck
test "$(docker logs "$container" 2>&1 | grep -c 'Первичный пароль')" -eq 1
test "$(docker logs "$container" 2>&1 | grep -c '127\.0\.0\.1\|xs2://')" -eq 0
echo "Повторный запуск с тем же томом и проверка журнала прошли"

# Вторая нода использует ту же изолированную петлю и другие порты.
# PIN и приглашение не попадают в конфигурацию постоянного контейнера.
cp install.sh compose.off.yaml "$tmp/"
sed "s/network_mode: host/network_mode: container:$container/; /    environment:/a\\
      XNODE_HTTPS: 1443\\
      XNODE_HUB: 18443
" compose.yaml > "$tmp/compose.yaml"
probe join | XNODE_HOME="$tmp/state" XNODE_PROJECT="$project" XNODE_DIRECTORY=off \
    "$tmp/install.sh" --join - --ip 127.0.0.2 --egress off --image "$image_id" 2>&1 | sed '/Первичный пароль/d'
replica exec -T xnode /xnode healthcheck
if docker inspect "$(replica ps -q xnode)" | grep -q 'xs2://'; then exit 1; fi
echo "Установка второй ноды через --join прошла"
