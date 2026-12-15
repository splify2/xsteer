#!/bin/sh
# Из корня дерева. Задержка 13 мс на входе каждого TUN, внешний сокет на loopback.
set -eu
umask 077
export XS_WORK=$(mktemp -d)
export XS_MODE=${XS_MODE:-tcp} XS_CONNS=${XS_CONNS:-1}
cleanup(){
 if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi
 cat "$XS_WORK/hub.log" 2>/dev/null || true
 rm -rf "$XS_WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
go run ./tests/xtun "$XS_WORK"
bin=${XS_BENCH_BIN:-$XS_WORK/bench}
if [ -z "${XS_BENCH_BIN:-}" ]; then go test -c -tags xtunbench -o "$bin" ./hub; fi
XS_ROLE=hub taskset -c "${XS_CPU:-0}" "$bin" -test.run '^TestNative$' -test.v -test.timeout 120s >"$XS_WORK/hub.log" 2>&1 &
pid=$!
while [ ! -s "$XS_WORK/port" ]; do kill -0 "$pid"; sleep 0.05; done
XS_ROLE=client "$bin" -test.run '^TestNative$' -test.v -test.timeout 120s
wait "$pid"
pid=
