#!/usr/bin/env python3
"""Read run.sh logs or saved measurement records and print Markdown tables."""

import argparse
import sys
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("logs", nargs="+", type=Path)
parser.add_argument("--check", action="store_true", help="require a complete passing matrix")
args = parser.parse_args()
runs, events, handshakes, udp = {}, {}, {}, {}
tables = {"RUN": (runs, 4, 7), "EVENT": (events, 2, 2),
          "HS": (handshakes, 2, 1), "UDP": (udp, 3, 2)}
modes = ["wg", "kernel", "quic", "tcp", "auto"]
kernel_skipped = False
for path in args.logs:
    for line in path.read_text(errors="replace").splitlines():
        if line == "SKIP kernel":
            kernel_skipped = True
        if line.startswith(("FAIL", "WARN: iperf", "status=")) and line != "status=0":
            sys.exit(f"{path} — {line}")
        fields = line.split()
        if not fields or fields[0] not in tables:
            continue
        table, keys, values = tables[fields[0]]
        key = tuple(fields[1:1+keys])
        if key in table or len(fields) != 1+keys+values or key[0] not in modes:
            sys.exit(f"{path} — некорректная или повторная строка {line}")
        table[key] = fields[1+keys:]

if kernel_skipped and not any(k[0] == "kernel" for k in (*runs, *events, *udp)):
    modes.remove("kernel")

errors = []
pairs = [(n, d) for n in ("1", "4") for d in ("up", "down")]
passed = tested = 0


def row(*columns):
    print("|", " | ".join(map(str, columns)), "|")


def header(*columns):
    print()
    row(*columns)
    row(*(["---"] * len(columns)))


header("Сеть", "Режим", "1 ↑", "1 ↓", "4 ↑", "4 ↓", "RTT, мс", "CPU, мс/Мбит", "Потери ICMP")
for profile in "abc":
    for mode in modes:
        data = [runs.get((mode, profile, n, d)) for n, d in pairs]
        if not all(data):
            errors.append(f"{profile} {mode} — неполный набор RUN")
            continue
        rate, rtt, lost, sent, cpu, ticks, seconds = zip(*data)
        if "NA" in (*rtt, *lost, *sent, *cpu) or not all(float(r) > 0 for r in rate):
            errors.append(f"{profile} {mode} — пропуск в RUN")
            continue
        loss = sum(map(int, lost))
        if profile == "a" and mode in ("quic", "tcp", "auto") and loss:
            errors.append(f"{mode} — потеряно ICMP {loss}")
        row(profile, mode, *rate, " / ".join(str(round(float(x))) for x in rtt),
            " / ".join(str(round(float(x))) for x in cpu), f"{loss}/{sum(map(int, sent))}")
        if profile != "c" and mode == "quic":
            ratios = []
            for (n, d), r in zip(pairs, rate):
                ref = runs.get(("wg", profile, n, d))
                if not ref or float(ref[0]) <= 0:
                    errors.append("нет ненулевого эталона wg")
                    break
                ratio = float(r) / float(ref[0])
                tested += 1
                passed += ratio >= 0.7
                ratios.append(f"{ratio:.1%}")
            if len(ratios) == 4:
                row(profile, "QUIC / wg", *ratios, "", "", "")
print(f"\nПорог 70% пройден в {passed} из {tested} измерений.")

if events:
    header("Режим", "d ICMP, с", "d TCP, с", "d IK", "e ICMP, с", "e TCP, с", "e IK")
for mode in modes:
    cells = []
    for p in "de":
        t = events.get((mode, p))
        if not t:
            errors.append(f"{mode} {p} — нет EVENT")
            break
        hs = handshakes.get((mode, p), ["—"])[0]
        if mode in ("quic", "tcp", "auto"):
            if hs == "—" or (mode == "quic" and p == "d" and hs != "1"):
                errors.append(f"{mode} {p} — проверить число рукопожатий")
            if any(x == "NA" or not 0 <= float(x) <= 2 for x in t):
                errors.append(f"{mode} {p} — превышены 2 с или нет ответа")
        cells.extend([*t, hs])
    else:
        row(mode, *cells)

if udp:
    header("Режим", "Потери UDP ↑", "Потери UDP ↓")
for mode in modes:
    cells = []
    for direction in ("up", "down"):
        counts = udp.get((mode, "a", direction))
        if not counts or int(counts[1]) <= 0:
            errors.append(f"{mode} {direction} — нет UDP")
            break
        if mode in ("quic", "tcp", "auto") and int(counts[0]):
            errors.append(f"{mode} {direction} — потеряно UDP {counts[0]}")
        cells.append("/".join(counts))
    else:
        row(mode, *cells)

if passed != 8:
    errors.append("скорость QUIC ниже 70% wg или неполный набор a/b")
if args.check and errors:
    sys.exit("\n".join(errors))
