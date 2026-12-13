#!/bin/bash
# Запуск из корня репозитория на Linux amd64. Изменяем только гостевой lo.
set -euo pipefail
k=${KERNEL_RELEASE:?укажите версию гостевого ядра}
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
out="$PWD/dist/netem"
mkdir -p "$dir"/root/{dev,sys,proc,tmp,bin} "$out"
CGO_ENABLED=0 go test -tags netem -c -o "$dir/root/bench" ./transport
cp "${BRUTAL_KO:?укажите собранный brutal.ko для гостевого ядра}" "$dir/root/brutal.ko"
cd "$dir/root"
cp "$(command -v busybox)" bin/
ln -s busybox bin/sh
for pkg in tc ethtool; do
    bin=$(command -v "$pkg")
    cp "$bin" bin/
    for lib in $(ldd "$bin" | awk '/=> \//{print $3} $1 ~ /^\//{print $1}'); do
        cp -L --parents "$lib" .
    done
done
for mod in sch_netem tcp_bbr; do
    path=$(modinfo -k "$k" -n "$mod")
    case "$path" in
        *.zst) zstd -dc "$path" > "$mod.ko" ;;
        *.xz) xz -dc "$path" > "$mod.ko" ;;
        *) cp "$path" "$mod.ko" ;;
    esac
done
cat >init <<'INIT'
#!/bin/sh
export PATH=/bin
set -e
trap "poweroff -f" EXIT
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs none /dev
insmod /sch_netem.ko
insmod /tcp_bbr.ko
insmod /brutal.ko
cat /proc/sys/net/ipv4/tcp_available_congestion_control
ip link set lo mtu 1500 up
ethtool -K lo tso off gso off gro off
echo 16777216 >/proc/sys/net/core/rmem_max
echo 16777216 >/proc/sys/net/core/wmem_max
export QUIC_GO_DISABLE_GSO=true
/bench -test.v -test.run TestNetem -test.timeout 4m
poweroff -f
INIT
chmod +x init
find . -print0 | cpio --null -o -H newc >../initrd
for round in 1 2 3; do
    for loss in 1 5; do
        timeout 340 qemu-system-x86_64 -machine accel=tcg -cpu max -smp 2 -m 768 \
            -nographic -no-reboot -nodefaults -serial stdio -net none \
            -kernel "/boot/vmlinuz-$k" -initrd ../initrd \
            -append "console=ttyS0 quiet panic=-1 XS_LOSS=$loss" \
            >"$out/$loss-$round.log" 2>&1 &
    done
    wait
    for loss in 1 5; do
        log="$out/$loss-$round.log"
        grep -q '^PASS' "$log" && [ "$(grep -c "^RESULT $loss " "$log")" = 12 ] || {
            cat "$log"
            exit 1
        }
        grep '^RESULT' "$log"
    done
done
