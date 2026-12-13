#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aggregate_exp2.py - 由 exp2 各輪 raw CSV + markers 重算表4-6（服務可用性）。"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "thesis_export_v2" / "raw"
OUT_T = ROOT / "thesis_export_v2" / "tables"
SCEN = [("no_defense", "無防禦（關閉 SYN cookies）"),
        ("host_defense", "主機防禦（開啟 SYN cookies）"),
        ("sdn_block", "SDN 封鎖（偵測後封鎖來源）")]


def phase_stats(csvp, mk):
    rows = list(csv.DictReader(open(csvp, encoding="utf-8")))
    a0, a1 = mk["attack_start"], mk["attack_stop"]
    ph = {"before": [], "during": [], "after": []}
    lats = []
    for r in rows:
        ep = float(r["epoch"]); ok = int(r["ok"])
        if ok:
            lats.append(float(r["latency_ms"]))
        (ph["before"] if ep < a0 else ph["during"] if ep < a1 else ph["after"]).append(ok)
    av = lambda x: (sum(x) / len(x) * 100) if x else None
    ml = (sum(lats) / len(lats)) if lats else None
    return av(ph["before"]), av(ph["during"]), av(ph["after"]), ml


def avg(xs):
    xs = [x for x in xs if x is not None]
    return (sum(xs) / len(xs)) if xs else None


def main():
    OUT_T.mkdir(parents=True, exist_ok=True)
    rows_out = []
    for key, label in SCEN:
        runs = []
        k = 1
        while (RAW / f"exp2_{key}_run{k}.csv").exists():
            mk = json.loads((RAW / f"exp2_{key}_run{k}_markers.json").read_text())
            runs.append(phase_stats(RAW / f"exp2_{key}_run{k}.csv", mk))
            k += 1
        if not runs:
            continue
        b = avg([r[0] for r in runs]); d = avg([r[1] for r in runs])
        a = avg([r[2] for r in runs]); ml = avg([r[3] for r in runs])
        rows_out.append([label,
                         f"{b:.1f}%" if b is not None else "—",
                         f"{d:.1f}%" if d is not None else "—",
                         f"{a:.1f}%" if a is not None else "—",
                         f"{ml:.0f}" if ml is not None else "—",
                         len(runs)])
        print(f"{label}: before={b:.1f} during={d:.1f} after={a:.1f} lat={ml:.0f} (n={len(runs)})")

    with open(OUT_T / "表4-6_服務可用性.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["情境", "攻擊前可用率", "攻擊中可用率", "攻擊後可用率", "平均回應延遲（ms）", "重複次數"])
        w.writerows(rows_out)
    print(f"寫入 {OUT_T/'表4-6_服務可用性.csv'}")


if __name__ == "__main__":
    main()
