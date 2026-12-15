#!/bin/sh
# Из корня дерева. Задержка 13 мс на входе каждого TUN, внешний сокет на loopback.
set -eu
umask 077
XS_WORK=$(mktemp -d)
export XS_WORK
export XS_MODE=${XS_MODE:-tcp} XS_CONNS=${XS_CONNS:-1}
if [ "${XS_OUTER:-0}" = 1 ] && [ "$XS_MODE" != quic ] && [ "$XS_MODE" != auto ]; then
 echo "Внешняя задержка поддерживает только QUIC" >&2
 rmdir "$XS_WORK"
 exit 1
fi
cleanup(){
 if [ -n "${relay:-}" ]; then kill "$relay" 2>/dev/null || true; fi
 if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi
 cat "$XS_WORK/hub.log" 2>/dev/null || true
 rm -rf "$XS_WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
if [ -n "${XS_FIXTURE:-}" ]; then "$XS_FIXTURE" "$XS_WORK"; else go run ./tests/xtun "$XS_WORK"; fi
bin=${XS_BENCH_BIN:-$XS_WORK/bench}
if [ -z "${XS_BENCH_BIN:-}" ]; then go test -c -tags xtunbench -o "$bin" ./hub; fi
XS_ROLE=hub taskset -c "${XS_CPU:-0}" "$bin" -test.run '^TestNative$' -test.v -test.timeout 120s >"$XS_WORK/hub.log" 2>&1 &
pid=$!
while [ ! -s "$XS_WORK/port" ]; do kill -0 "$pid"; sleep 0.05; done
if [ "${XS_OUTER:-0}" = 1 ]; then
 mv "$XS_WORK/port" "$XS_WORK/hub.port"
 taskset -c "${XS_RELAY_CPU:-2-4}" "$bin" -test.run '^TestUDPDelay$' -test.v -test.timeout 120s &
 relay=$!
 while [ ! -s "$XS_WORK/port" ]; do kill -0 "$relay"; sleep 0.05; done
 grep '^Udp:' /proc/net/snmp
fi
if [ -n "${XS_CLIENT_CPU:-}" ]; then set -- taskset -c "$XS_CLIENT_CPU"; else set --; fi
XS_ROLE=client "$@" "$bin" -test.run '^TestNative$' -test.v -test.timeout 120s
if [ -n "${relay:-}" ]; then
 grep '^Udp:' /proc/net/snmp
 kill "$relay"
 wait "$relay"
 relay=
fi
wait "$pid"
pid=
