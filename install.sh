#!/usr/bin/env bash
# Один каталог настроек и постоянный проект Compose на ноду.
set -euo pipefail
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
sudo ./install.sh [--ip IPv4] [--domain домен] [--image архив.tar|реестр/образ:тег]
                  [--join 'xs2://2/…' | --join -] [--egress nat|off] [--resolver dot|0|порт]
sudo ./install.sh --update архив.tar|реестр/образ:тег
HELP
}
src=$(cd "$(dirname "$0")" && pwd)
home=${XNODE_HOME:-/etc/xsteer-node}
project=${XNODE_PROJECT:-xsteer-node}
settings="$home/node.env"
ip=${XNODE_IP:-}
domain=${XNODE_DOMAIN:-}
egress=${XNODE_EGRESS:-nat}
resolver=${XNODE_RESOLVER:-dot}
pool=${XNODE_POOL:-}
directory=${XNODE_DIRECTORY:-}
image=${XNODE_IMAGE:-}
pin=${XNODE_PIN:-}
unset XNODE_IP XNODE_DOMAIN XNODE_EGRESS XNODE_RESOLVER XNODE_POOL XNODE_DIRECTORY XNODE_IMAGE XNODE_PIN XNODE_JOIN
join=
mode=init
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --ip) ip=${2:?Нужен IPv4} ;;
        --domain) domain=${2:?Нужен домен} ;;
        --image) image=${2:?Нужен образ} ;;
        --egress) egress=${2:?Нужен режим выхода} ;;
        --resolver) resolver=${2:?Нужен режим DNS} ;;
        --join) join=${2:?Нужна ссылка}; mode=join ;;
        --update) [[ $# == 2 && $mode == init ]] || die 'Укажите только --update и образ'
                  mode=update; image=${2:?Нужен образ} ;;
        *) usage >&2; exit 2 ;;
    esac
    shift 2
done

ensure_docker() {
    if ! docker compose version >/dev/null 2>&1; then
        (( EUID == 0 )) || die 'Для установки Docker запустите скрипт через sudo'
        if command -v apt-get >/dev/null; then
            apt-get update
            if apt-cache show docker-compose-plugin >/dev/null 2>&1; then
                apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
            elif apt-cache show docker-compose-v2 >/dev/null 2>&1; then
                apt-get install -y docker.io docker-compose-v2
            else
                # В старых выпусках Debian пакет docker-compose может быть только v1.
                . /etc/os-release
                [[ "$ID" == debian || "$ID" == ubuntu ]] || die 'Установите Docker Engine с Compose v2 для вашей системы'
                apt-get install -y ca-certificates curl
                install -d -m 0755 /etc/apt/keyrings
                curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/xsteer-docker.asc
                chmod 644 /etc/apt/keyrings/xsteer-docker.asc
                printf 'deb [arch=%s signed-by=/etc/apt/keyrings/xsteer-docker.asc] https://download.docker.com/linux/%s %s stable\n' \
                    "$(dpkg --print-architecture)" "$ID" "$VERSION_CODENAME" > /etc/apt/sources.list.d/xsteer-docker.list
                apt-get update
                apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
            fi
        elif command -v dnf >/dev/null; then
            dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
        else
            die 'Установите Docker Engine с Compose v2 для вашей системы'
        fi
    fi
    if ! docker info >/dev/null 2>&1; then
        (( EUID == 0 )) || die 'Нет доступа к Docker. Запустите скрипт через sudo'
        systemctl enable --now docker
    fi
    docker info >/dev/null 2>&1 || die 'Docker недоступен'
    docker compose version >/dev/null || die 'Нужен Docker Compose v2'
}

# Локальный уникальный тег сохраняет предыдущий образ даже при повторном
# docker load архива с таким же тегом. Не выбираем первый из нескольких образов.
load_image() {
    local output ref actual
    if [[ -f "$image" ]]; then
        output=$(docker load -i "$image")
        ref=$(printf '%s\n' "$output" | sed -nE 's/^Loaded image( ID)?: //p')
        [[ -n $ref && $ref != *$'\n'* ]] || die 'Укажите архив docker save одного образа'
    else
        ref=$image
        [[ $ref != -* && $ref != *.tar && $ref != *.tar.gz ]] || die 'Архив не найден'
        if [[ $ref == */* ]] || ! docker image inspect "$ref" >/dev/null 2>&1; then
            docker pull "$ref"
        fi
    fi
    actual=$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$ref")
    [[ "$actual" == "linux/$arch" ]] || die "Образ $actual не подходит для linux/$arch"
    image_id=$(docker image inspect -f '{{.Id}}' "$ref")
    candidate="xsteer-node:local-${image_id:7:20}"
    docker tag "$image_id" "$candidate"
}

[[ $(uname -s) == Linux ]] || die 'Для ноды нужен Linux'
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die 'Нужна архитектура amd64 или arm64' ;;
esac
[[ $project =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die 'Проверьте XNODE_PROJECT'
mkdir -p "$home"
exec 9>"$home/install.lock"
flock -n 9 || die 'Установка уже выполняется'
if [[ $mode == update ]]; then
    [[ -s $settings ]] || die 'Установленная нода не найдена'
    # Не выполняем содержимое env-файла как shell-код.
    ip=$(sed -n 's/^XNODE_IP=//p' "$settings")
    egress=$(sed -n 's/^XNODE_EGRESS=//p' "$settings")
else
    [[ ! -e $settings ]] || die 'Нода уже установлена. Для обновления используйте --update'
    if [[ $join == - ]]; then
        IFS= read -rs -p 'Ссылка новой ноды: ' join
        printf '\n'
    fi
    if [[ $mode == join ]]; then
        [[ $join == xs2://2/* && $join != *$'\n'* ]] || die 'Укажите приглашение новой ноды xs2'
        if [[ -z $pin && -t 0 ]]; then
            IFS= read -rs -p 'PIN приглашения, если задан: ' pin
            printf '\n'
        fi
    fi
    if [[ -z $ip ]]; then read -rp 'IPv4 ноды: ' ip; fi
    if [[ -z $domain && $mode == init ]]; then read -rp 'Домен сети без .xst [local]: ' domain; domain=${domain:-local}; fi
    [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die 'Проверьте IPv4'
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [[ $octet == 0 || $octet != 0* && $octet -le 255 ]] || die 'Проверьте IPv4'
    done
    [[ $domain =~ ^[a-z0-9.-]*$ && $domain != *.xst ]] || die 'Укажите домен без .xst'
    [[ $pool =~ ^[0-9./]*$ && $directory =~ ^[a-zA-Z0-9:/._-]*$ ]] || die 'Проверьте XNODE_POOL и XNODE_DIRECTORY'
    [[ $resolver == dot || $resolver =~ ^[0-9]{1,5}$ ]] || die 'Проверьте XNODE_RESOLVER'
    if [[ $resolver != dot ]]; then
        (( 10#$resolver <= 65535 )) || die 'Проверьте порт XNODE_RESOLVER'
        resolver=$((10#$resolver))
    fi
    if [[ -z $image ]]; then
        for file in "$src/xsteer-node-$arch.tar" "$src/dist/xsteer-node-$arch.tar"; do
            if [[ -f $file ]]; then image=$file; break; fi
        done
    fi
fi
[[ $egress == nat || $egress == off ]] || die 'Выберите nat или off'
ensure_docker
if [[ -z $image ]]; then
    image="xsteer-node:$arch"
    docker image inspect "$image" >/dev/null 2>&1 || die "Положите xsteer-node-$arch.tar рядом с install.sh или задайте --image"
fi
if [[ $mode != update ]]; then load_image; fi
if [[ $egress == nat ]]; then
    [[ -c /dev/net/tun ]] || die 'Нет /dev/net/tun. Включите TUN или задайте --egress off'
    if [[ $(cat /proc/sys/net/ipv4/ip_forward) != 1 ]]; then
        (( EUID == 0 )) || die 'Для NAT нужен IPv4 forwarding на хосте'
        sysctl -w net.ipv4.ip_forward=1
        printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/90-xsteer-node.conf
    fi
fi

if [[ $mode != update ]]; then
    install -m 600 "$src/compose.yaml" "$home/compose.yaml"
    install -m 600 "$src/compose.off.yaml" "$home/compose.off.yaml"
fi
files=(-f "$home/compose.yaml")
if [[ $egress == off ]]; then files+=(-f "$home/compose.off.yaml"); fi
envfile=$settings
compose() { docker compose -p "$project" --env-file "$envfile" "${files[@]}" "$@"; }
start() {
    local container
    compose up -d --force-recreate --no-build --pull never --wait --wait-timeout 90 xnode || return 1
    container=$(compose ps -q xnode) || return 1
    [[ -n $container && $(docker inspect -f '{{.State.Health.Status}}' "$container") == healthy ]]
}
tmp=$(mktemp "$home/.env.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
if [[ $mode == update ]]; then
    current=$(compose ps -aq xnode)
    [[ -n $current ]] || die 'Контейнер установленной ноды не найден'
    old=$(docker inspect -f '{{.Image}}' "$current")
    rollback="xsteer-node:local-${old:7:20}"
    docker tag "$old" "$rollback"
    load_image
    sed "/^XNODE_IMAGE=/d" "$settings" > "$tmp"
    printf 'XNODE_IMAGE=%s\n' "$candidate" >> "$tmp"
    envfile=$tmp
    if ! start; then
        printf 'Новая версия не прошла проверку. Возвращаем предыдущий образ.\n' >&2
        docker tag "$old" "$rollback"
        envfile=$settings
        XNODE_IMAGE=$rollback start || die 'Не удалось восстановить ноду. Том сохранён. Проверьте журнал Compose'
        die 'Предыдущий образ восстановлен и прошёл проверку'
    fi
    mv "$tmp" "$settings"
    envfile=$settings
else
    printf 'XNODE_IP=%s\nXNODE_DOMAIN=%s\nXNODE_EGRESS=%s\nXNODE_RESOLVER=%s\nXNODE_IMAGE=%s\nXNODE_POOL=%s\nXNODE_DIRECTORY=%s\n' \
        "$ip" "$domain" "$egress" "$resolver" "$candidate" "$pool" "$directory" > "$tmp"
    if [[ -n ${XNODE_SNI:-} ]]; then
        [[ $XNODE_SNI =~ ^[a-zA-Z0-9.,\ -]+$ ]] || die 'Проверьте XNODE_SNI'
        printf 'XNODE_SNI=%s\n' "$XNODE_SNI" >> "$tmp"
    fi
    for key in XNODE_DSCP XNODE_QUEUE XNODE_BULK_PATHS XNODE_UPDATE_KEY; do
        value=${!key:-}
        [[ -z $value ]] && continue
        [[ $value =~ ^[a-zA-Z0-9+/=]+$ ]] || die "Проверьте $key"
        printf '%s=%s\n' "$key" "$value" >> "$tmp"
    done
    envfile=$tmp
    compose config -q
    if [[ $mode == join ]]; then
        printf '%s\n%s\n' "$join" "$pin" | compose run --rm -T --no-deps --pull never xnode join
        unset join pin
    else
        compose run --rm -T --no-deps --pull never xnode init
    fi
    mv "$tmp" "$settings"
    envfile=$settings
    start || die 'Нода создана, но не готова. Том и настройки сохранены. Проверьте журнал Compose'
fi
printf 'Панель https://%s/\n' "$ip"
compose logs --no-log-prefix xnode | grep 'Отпечаток резервного сертификата' | tail -1 || true
