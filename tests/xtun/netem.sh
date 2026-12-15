#!/bin/sh
# Из корня дерева: XSTEER_BIN=./build/xsteer sh tests/xtun/netem.sh
# Нужны iproute2, iperf3, taskset и права на создание пространств имён.
set -eu
umask 077
bin=${XSTEER_BIN:-./build/xsteer}
work=$(mktemp -d)
hub=xh$$
cli=xc$$
created=""
cleanup(){
 for ns in $created; do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  ip netns del "$ns" 2>/dev/null || true
 done
 rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
if [ -n "${XS_FIXTURE:-}" ]; then
 "$XS_FIXTURE" "$work"
else
 go run ./tests/xtun "$work"
fi
ip netns add "$hub"
created=$hub
ip netns add "$cli"
created="$hub $cli"
ip link add ha netns "$hub" type veth peer name ah netns "$cli"
ip -n "$hub" addr add 10.212.1.1/24 dev ha
ip -n "$cli" addr add 10.212.1.2/24 dev ah
setup(){
 ip -n "$1" link set lo up
 ip -n "$1" link set "$2" up
 if [ -n "${XS_PING:-}" ]; then
  # При MTU 1500 и 200 Мбит/с 3000 полных пакетов вмещают
  # 180 мс вместе с фиксированной задержкой.
  ip netns exec "$1" tc qdisc add dev "$2" root netem limit 3000 delay "${XS_DELAY:-20}ms" rate 200mbit loss "${XS_LOSS:-1}%"
 else
  ip netns exec "$1" tc qdisc add dev "$2" root netem limit 8192 delay 13ms rate 1gbit loss 0%
 fi
}
setup "$hub" ha
setup "$cli" ah
ip netns exec "$hub" taskset -c "${XS_CPU:-0}" "$bin" hub "$work/hub.conf" --dev xsh &
sleep 1
if [ -n "${XS_PING:-}" ]; then
 ip netns exec "$hub" "$XS_PING" server &
fi
ip netns exec "$hub" iperf3 -s >/dev/null &
sleep 1
echo "== direct =="
ip netns exec "$cli" iperf3 -c 10.212.1.1 -R -P 1 -t 5 -i 2
for mode in ${XS_MODES:-tcp quic}; do
 for n in ${XS_CONNS:-1 4}; do
  echo "== $mode --conns $n =="
  state="$work/$mode-$n.json"
  ip netns exec "$cli" "$bin" up "$work/$mode.conf" --dev xsa --conns "$n" --state "$state" &
  client=$!
  sleep 4
  if [ -n "${XS_PING:-}" ]; then
   echo "PHASE idle"
   ip netns exec "$cli" "$XS_PING" "${XS_IDLE:-4}s"
   cat "$state"
   if [ "${XS_ASSERT_FAST:-0}" = 1 ]; then "$XS_PING" verify "$state" "$n"; fi
   for direction in down up; do
    echo "PHASE $direction"
    set --
    if [ "$direction" = down ]; then set -- -R; fi
    ip netns exec "$cli" iperf3 -c 10.79.0.1 "$@" -P 1 -t "${XS_SECS:-10}" -i 2 >"$work/speed" &
    load=$!
    sleep 1
    ip netns exec "$cli" "$XS_PING" "$((${XS_SECS:-10}-2))s"
    wait "$load"
    cat "$work/speed"
    cat "$state"
    sleep 1
   done
  else
   ip netns exec "$cli" iperf3 -c 10.79.0.1 -R -P 1 -t "${XS_SECS:-10}" -i 2
  fi
  sleep 2
  cat "$state"
  ip netns exec "$cli" ip -s link show xsa
  ip netns exec "$hub" ip -s link show xsh
  kill "$client"
  wait "$client" || true
 done
done
ip netns exec "$hub" tc -s qdisc show dev ha
ip netns exec "$cli" tc -s qdisc show dev ah
if [ "${XS_PROBE:-1}" = 1 ]; then
 if [ -n "${XS_FIXTURE:-}" ]; then
  ip netns exec "$cli" "$XS_FIXTURE" "$work" probe
 else
  go build -o "$work/fixture" ./tests/xtun
  ip netns exec "$cli" "$work/fixture" "$work" probe
 fi
fi
