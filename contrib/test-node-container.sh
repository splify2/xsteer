#!/bin/sh
# Проверяем панель и клиент на петле в сетевом пространстве ноды.
# Порты наружу не публикуются. Пароль не проходит через argv и файлы.
set -eu
cd "$(dirname "$0")/.."
image=${1:-xsteer-node:local}
tmp=$(mktemp -d)
container=
cleanup() {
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
container=$(docker run --pull never -d --network none --read-only --cap-drop ALL \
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
docker logs "$container" 2>&1 | awk '/Первичный пароль/{pw=$NF} /Отпечаток резервного сертификата/{pin=$NF} END {print pin,pw}' |
    docker run --pull never --rm -i --network "container:$container" --read-only --cap-drop ALL \
        --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 \
        -v "$tmp:/probe:ro" --entrypoint /probe/check "$image"
docker restart "$container" >/dev/null
wait_start 2
test "$(docker logs "$container" 2>&1 | grep -c 'Первичный пароль')" -eq 1
test "$(docker logs "$container" 2>&1 | grep -c '127\.0\.0\.1\|xs2://')" -eq 0
echo "Повторный запуск с тем же томом и проверка журнала прошли"
