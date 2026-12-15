#!/bin/sh
# Linux, iproute2, ethtool, iputils-ping, iperf3, taskset, wg, wireguard-go.
set -eu
umask 077
export LC_ALL=C WG_PROCESS_FOREGROUND=1
dir=$(mktemp -d)
hub=wh$$
cli=wc$$
created=""
cleanup() {
 for ns in $created; do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  ip netns del "$ns" || true
 done
 rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cpu=${XS_CPU:-0}
secs=${XS_SECS:-10}
bin=${XSTEER_BIN:-./build/xsteer}
if [ -z "${XSTEER_BIN:-}" ]; then
 bin=$dir/xsteer
 go build -o "$bin" ./cmd/xsteer
fi
if [ -z "${XS_FIXTURE:-}" ]; then
 go build -o "$dir/profiles" ./tests/xtun
 XS_FIXTURE=$dir/profiles
fi
echo "# $(uname -r) cpu=$cpu seconds=$secs"
iperf3 --version | head -1
for mode in ${XS_MODES:-wg kernel quic tcp auto}; do
 for profile in ${XS_PROFILES:-a b c d e}; do
 (
 set -eu
 trap cleanup EXIT
 trap 'exit 1' INT TERM
 dir=$dir/$mode-$profile
 mkdir "$dir"
 echo "# $mode $profile"
 case $profile in
 a|d|e) shape="delay 13ms rate 1gbit loss 0%" ;;
 b) shape="delay 25ms rate 100mbit loss 1%" ;;
 c) shape="delay 40ms rate 50mbit loss 3% reorder 1%" ;;
 *) exit 2 ;;
 esac
 for ns in "$hub" "$cli"; do
  ip netns add "$ns"
  created="$created $ns"
  ip -n "$ns" link set lo up
 done
 ip link add ha netns "$hub" type veth peer name ah netns "$cli"
 ip -n "$hub" addr add 10.212.1.1/24 dev ha
 ip -n "$cli" addr add 10.212.1.2/24 dev ah
 setup() {
  ip -n "$1" link set "$2" up
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off >/dev/null
  ip netns exec "$1" tc qdisc add dev "$2" root netem limit 8192 $shape
 }
 setup "$hub" ha
 setup "$cli" ah
 # Фоновые процессы запускаются непосредственно, чтобы $! был PID сервера.
 case "$mode" in
 wg|kernel)
   if [ "$mode" = kernel ]; then
    if ! ip -n "$hub" link add "$hub" type wireguard; then echo "SKIP kernel"; exit 0; fi
    if [ "$(grep -c '^cpu[0-9]' /proc/stat)" != 1 ]; then
     echo "Для kernel требуется система с одним online CPU" >&2
     exit 2
    fi
    ip -n "$cli" link add "$cli" type wireguard
   else
    ip netns exec "$hub" taskset -c "$cpu" wireguard-go -f "$hub" &
    pid=$!
    ip netns exec "$cli" wireguard-go -f "$cli" &
    sleep 1
   fi
   wg genkey > "$dir/h"
   wg genkey > "$dir/c"
   ip netns exec "$hub" wg set "$hub" private-key "$dir/h" listen-port 4455 peer "$(wg pubkey < "$dir/c")" allowed-ips 10.79.0.2/32
   ip netns exec "$cli" wg set "$cli" private-key "$dir/c" peer "$(wg pubkey < "$dir/h")" allowed-ips 10.79.0.1/32 endpoint 10.212.1.1:4455
   ip -n "$hub" addr add 10.79.0.1/24 dev "$hub"
   ip -n "$cli" addr add 10.79.0.2/24 dev "$cli"
   for ns in "$hub" "$cli"; do ip -n "$ns" link set "$ns" mtu 1420 up; done
   ;;
 quic|tcp|auto)
   "$XS_FIXTURE" "$dir"
   if [ "$profile" = e ]; then
    ip -n "$cli" route add default via 10.212.1.1
    sed -i 's|^AllowedIPs = .*|AllowedIPs = 0.0.0.0/0|' "$dir/$mode.conf"
   fi
   sed -i '/^\[Interface\]/a MTU = 1420' "$dir/hub.conf" "$dir/$mode.conf"
   ip netns exec "$hub" taskset -c "$cpu" "$bin" hub "$dir/hub.conf" --dev xsh >"$dir/hub" 2>&1 &
   pid=$!
   sleep 1
   ip netns exec "$cli" "$bin" up "$dir/$mode.conf" --dev xsa --conns 1 --state "$dir/state" >"$dir/cli" 2>&1 &
   ;;
 *) exit 2 ;;
 esac
 ip netns exec "$hub" iperf3 -s >/dev/null &
 client() { ip netns exec "$cli" "$@"; }
 target=10.79.0.1
 for i in $(seq 1 30); do
  dev=xsa
  case "$mode" in wg|kernel) dev=$cli ;; esac
  ready=1
  if [ "$profile" = e ] && [ "$dev" = xsa ]; then
   ip -n "$cli" -4 route get 192.0.2.55 | grep -q 'dev xsa ' || ready=0
  fi
  if [ "$ready" = 1 ] && ip -n "$cli" -4 route get "$target" 2>/dev/null | grep -q "dev $dev " &&
     client ping -nc1 -W1 "$target" >/dev/null 2>&1; then break; fi
  if [ "$i" = 30 ]; then cat "$dir"/hub "$dir"/cli >&2; exit 1; fi
  sleep 0.5
 done
 ticks() {
  if [ "$mode" = kernel ]; then
   awk '/^cpu /{print $2+$3+$4+$7+$8;exit}' /proc/stat
  else
   awk '{print $14+$15}' "/proc/$pid/stat"
  fi
 }
 uptime_s() { read -r up rest </proc/uptime; echo "$up"; }
 case "$profile" in
 a|b|c)
  for n in ${XS_STREAMS:-1 4 udp}; do
   for direction in ${XS_DIRECTIONS:-up down}; do
    rev=""
    if [ "$direction" = down ]; then rev=-R; fi
    if [ "$n" = udp ]; then
     [ "$profile" = a ] || continue
     if ! client timeout "$((secs+30))" iperf3 -c "$target" $rev -u -l 512 -b 1M -t "$secs" -i 0 -f m >"$dir/u"; then cat "$dir/u"; exit 1; fi
     counts=$(awk '/receiver/{for(i=1;i<=NF;i++) if($i~/^[0-9]+\/[0-9]+$/){split($i,c,"/");print c[1],c[2]}}' "$dir/u")
     test -n "$counts" || { cat "$dir/u"; exit 1; }
     echo "UDP $mode $profile $direction $counts"
     continue
    fi
    ip netns exec "$cli" ping -n -i 0.1 -c "$((secs*10))" -W 2 "$target" >"$dir/ping" &
    pingpid=$!
    start=$(ticks)
    if ! client timeout "$((secs+30))" iperf3 -c "$target" $rev -P "$n" -t "$secs" -i 0 -f m >"$dir/i"; then cat "$dir/i"; exit 1; fi
    stop=$(ticks)
    wait "$pingpid" || true
    rate=$(awk '/Mbits\/sec.*receiver/{print $(NF-2)}' "$dir/i" | tail -1)
    rtt=$(awk -F/ '/^rtt/{print $5}' "$dir/ping")
    loss=$(awk '/packets transmitted/{print $1-$4}' "$dir/ping")
    test -n "$rate" || { cat "$dir/i"; exit 1; }
    sent=$(awk '/packets transmitted/{print $1}' "$dir/ping")
    cpu_ms=$(awk -v ticks="$((stop-start))" -v rate="$rate" -v secs="$secs" 'BEGIN{if(rate>0)printf "%.3f",10*ticks/(rate*secs);else print "NA"}')
    echo "RUN $mode $profile $n $direction $rate ${rtt:-NA} ${loss:-NA} ${sent:-NA} $cpu_ms $((stop-start)) $secs"
   done
  done
  ;;
 d|e)
  # Второй непустой интервал получателя iperf после события и свежий ICMP.
  # Запись на диск исключает зависимость от буферизации stdout awk.
  duration=18
  if [ "$profile" = e ]; then duration=78; fi
  ip netns exec "$cli" timeout "$((duration+10))" iperf3 -c "$target" -R -P 1 -t "$duration" -i 0.1 -f m --forceflush >"$dir/load" &
  load=$!
  sleep 5
  for i in $(seq 1 10); do
   if awk '/Mbits\/sec[ ]*$/ && $(NF-1)+0>0 {yes=1} END{exit !yes}' "$dir/load"; then break; fi
   if [ "$i" = 10 ]; then
    tail "$dir/load"
    if [ -f "$dir/cli" ]; then cat "$dir/cli" "$dir/hub"; fi
    echo "FAIL: нет загрузки до события"
    exit 1
   fi
   sleep 0.5
  done
  if [ "$profile" = e ]; then
   client tc qdisc replace dev ah root netem loss 100%
   ip netns exec "$hub" tc qdisc replace dev ha root netem loss 100%
   # Во время обрыва тестируем и адрес, который не принадлежит подсети TUN.
   case "$mode" in
    quic|tcp|auto)
     (sleep 20
      ip -n "$cli" -4 route get 192.0.2.55 >"$dir/route"
      client ping -nc1 -W1 192.0.2.55 >/dev/null || true
     ) &
     check_route=$!
     ;;
   esac
   sleep 30
   client tc qdisc replace dev ah root netem limit 8192 $shape
   ip netns exec "$hub" tc qdisc replace dev ha root netem limit 8192 $shape
  else
   # Смена адреса без отдельного разрыва сети. Старый адрес удаляем
   # только когда ядро уже может повысить вторичный до основного.
   client sh -c 'echo 1 >/proc/sys/net/ipv4/conf/ah/promote_secondaries'
   ip -n "$cli" addr add 10.212.1.3/24 dev ah
   ip -n "$cli" addr del 10.212.1.2/24 dev ah
  fi
  begin=$(uptime_s)
  lines=$(wc -l <"$dir/load")
  # ping -D отмечает приём ответа по часам гостя.
  stamp=$(date +%s.%N)
  delta=$(uptime_s)
  (client ping -D -n -i 0.1 -w 12 "$target" | awk -v t="$stamp" -v u="$delta" '/bytes from/{gsub(/[][]/,"",$1); printf "%.3f\n",u+($1-t); exit}') >"$dir/reply" &
  probe=$!
  data=""
  while kill -0 "$load" 2>/dev/null; do
   if awk -v skip="$lines" 'NR>skip && /Mbits\/sec[ ]*$/ && $(NF-1)+0>0 {if(++positive>=2)yes=1} END{exit !yes}' "$dir/load"; then
    data=$(uptime_s); break
   fi
   sleep 0.05
  done
  wait "$probe" || true
  if [ -n "${check_route:-}" ]; then
   wait "$check_route"
   cat "$dir/route"
   grep -q 'dev xsa ' "$dir/route" || { echo "FAIL: маршрут вне TUN"; exit 1; }
  fi
  ip -n "$cli" -4 route get 10.212.1.1
  ip -n "$cli" -4 route get "$target"
  wait "$load" || { echo "WARN: iperf не завершился штатно"; tail -3 "$dir/load"; }
  awk -v b="$begin" -v p="$(cat "$dir/reply")" -v d="$data" -v m="$mode" -v f="$profile" 'BEGIN{print "EVENT",m,f,(p ? p-b : "NA"),(d ? d-b : "NA")}'
  ;;
 esac
 if [ -f "$dir/cli" ]; then
  grep -E 'рукопожатие прошло|DATAGRAM|сеть:|QUIC недоступен|полный маршрут|поток молчит' "$dir/cli" || true
  echo "HS $mode $profile $(grep -c 'рукопожатие прошло' "$dir/cli" || true)"
  grep -E '"dropped"|"connections"|"last_handshake"' "$dir/state" || true
 fi
 for ns in "$hub" "$cli"; do ip netns exec "$ns" tc -s qdisc show | grep 'dropped' || true; done
 )
 done
done
