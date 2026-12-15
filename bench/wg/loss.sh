#!/bin/sh
# Запускать с теми же правами и переменными путей, что и run.sh.
# Каждый случай получает свежие сессии, в том числе после тайм-аута iperf.
set -eu
cd "$(dirname "$0")/../.."
export XS_CPU=${XS_CPU:-2} XS_SECS=${XS_SECS:-15}
status=0
for profile in a b c; do
 for mode in ${XS_MODES:-wg quic auto tcp}; do
  for n in 1 4; do
   for direction in up down; do
    if ! XS_MODES="$mode" XS_PROFILES="$profile" XS_STREAMS="$n" XS_DIRECTIONS="$direction" bench/wg/run.sh; then
     echo "FAILED $mode $profile $n $direction"
     status=1
    fi
   done
  done
 done
done
exit "$status"
