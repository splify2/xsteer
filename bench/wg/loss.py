#!/usr/bin/env python3
"""Парные пороги xloss по одному полному запуску loss.sh."""
import argparse
import math
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("log", type=Path)
parser.add_argument("--modes", nargs="+", default=["quic", "auto"])
args = parser.parse_args()
before = {"quic": (786, 801, 680, 501), "auto": (749, 721, 631, 536)}
runs = {}
errors = 0
for line in args.log.read_text(errors="replace").splitlines():
    f = line.split()
    if not f or f[0] != "RUN" or len(f) < 7:
        continue
    key = tuple(f[1:5])
    if key in runs:
        parser.error(f"повторный результат {key}")
    try:
        rate, rtt = map(float, f[5:7])
    except ValueError:
        continue
    if all(math.isfinite(x) and x > 0 for x in (rate, rtt)):
        runs[key] = (rate, rtt)

print("режим сеть потоков направление Мбит/с мс %WG RTT/WG итог")
for mode in args.modes:
    for net in "abc":
        for i, (n, direction) in enumerate((("1", "up"), ("1", "down"), ("4", "up"), ("4", "down"))):
            key = (net, n, direction)
            wg = runs.get(("wg", *key))
            data = runs.get((mode, *key))
            if not data or not wg:
                print(mode, *key, "нет пары")
                errors += 1
                continue
            rate, rtt = data
            target = 0.7 * wg[0] if net != "a" else before.get(mode, (0,) * 4)[i]
            ok = rate >= target and rtt <= 1.5 * wg[1]
            errors += not ok
            print(mode, *key, rate, rtt, f"{100 * rate / wg[0]:.1f}", f"{rtt / wg[1]:.2f}", "OK" if ok else "FAIL")
raise SystemExit(int(errors != 0))
