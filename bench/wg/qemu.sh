#!/bin/bash
set -euo pipefail
# Модуль ядра WG не подчиняется taskset. Гостю с ним даём один CPU.
modes=${1:-wg kernel quic tcp auto}
case " $modes " in
 *" kernel "*) vcpus=${4:-1}
   if [ "$vcpus" != 1 ]; then echo "kernel требует 1 vCPU" >&2; exit 2; fi ;;
 *) vcpus=${4:-2} ;;
esac
base=$(mktemp -d)
trap 'rm -rf "$base" "$base.cpio"' EXIT
kernel=$(readlink -f "${KERNEL:-/boot/vmlinuz}")
release=${kernel##*/vmlinuz-}
mkdir -p "$base"/{dev,proc,sys,tmp,run,etc,usr/bin,usr/sbin,bin}
for f in /usr/bin/{ip,iperf3,taskset,dash,ping,wg,date,timeout} /usr/sbin/{tc,ethtool}; do
 cp -L "$f" "$base/usr/bin/"
 ldd "$f" | awk '/\//{print $3 ~ /^\//?$3:$1}' | xargs -r cp -L --parents -t "$base/"
done
cp -L --parents /lib/x86_64-linux-gnu/libgcc_s.so.1 "$base/"
cp /usr/bin/busybox "$base/bin/"
ln -sf busybox "$base/bin/sh"
for mod in veth sch_netem tcp_bbr wireguard; do
 if [ "$mod" = wireguard ] && ! modinfo -k "$release" "$mod" >/dev/null 2>&1; then continue; fi
 modprobe --show-depends -S "$release" "$mod" | while read -r op path; do
  [ "$op" = insmod ] || continue
  fn=$(basename "$path" .zst)
  zstd -fdq "$path" -o "$base/$fn"
  echo "insmod /$fn" >> "$base/modules"
 done
done
cp bench/wg/run.sh "$base/"
cp "${WG_GO:-$(command -v wireguard-go)}" "$base/usr/bin/wireguard-go"
CGO_ENABLED=0 go build -o "$base/profiles" ./tests/xtun
CGO_ENABLED=0 go build -o "$base/xsteer" ./cmd/xsteer
cat > "$base/init" <<'EOT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /var/run /run/netns
mount --bind /run /var/run
. /modules
echo bbr >/proc/sys/net/ipv4/tcp_congestion_control
echo 8388608 >/proc/sys/net/core/rmem_max
echo 8388608 >/proc/sys/net/core/wmem_max
export XSTEER_BIN=/xsteer XS_FIXTURE=/profiles WG_PROCESS_FOREGROUND=1
EOT
printf 'export XS_MODES=%q XS_PROFILES=%q XS_SECS=%q XS_STREAMS=%q\n' "$modes" "${2:-a b c d e}" "${3:-5}" "${5:-1 4 udp}" >>"$base/init"
echo "/usr/bin/dash /run.sh; echo status=\$?; poweroff -f" >>"$base/init"
chmod +x "$base/init"
(cd "$base"; find . | cpio --quiet -o -H newc > "$base.cpio")
timeout 3600 qemu-system-x86_64 -nodefaults -m 1024 -smp "$vcpus" -accel tcg,thread=multi -cpu max -display none -serial stdio -no-reboot -kernel "$kernel" -initrd "$base.cpio" -append 'console=ttyS0 quiet panic=-1 nokaslr mitigations=off' | tee "$base/status"
grep -q '^status=0' "$base/status"
