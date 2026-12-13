#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_figs.py - 產生實驗圖（≥300 dpi，ASCII 標籤避免 CJK 字型缺字）：
  fig_availability.png  三情境服務可用性+延遲時間序列（標注攻擊起訖與封鎖時點）
  fig_sensitivity.png   偵測敏感度（偵測率 vs 攻擊強度/門檻，近門檻）
資料來源：thesis_export_v2/raw/exp2_*.csv + markers、raw/exp1_sensitivity.csv
輸出到 thesis_export_v2/figures/。
"""
import csv
import glob
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "thesis_export_v2" / "raw"
FIG = ROOT / "thesis_export_v2" / "figures"
THR = {"syn_flood": 30, "ssh_net": 10, "icmp_flood": 50, "udp_flood": 100, "port_scan": 20}
SCEN = [("no_defense", "No defense (SYN cookies off)", "#c0392b"),
        ("host_defense", "Host defense (SYN cookies on)", "#27ae60"),
        ("sdn_block", "SDN block (detect + ban)", "#2c6fb3")]


def load_run(scenario, k=1):
    csvp = RAW / f"exp2_{scenario}_run{k}.csv"
    mkp = RAW / f"exp2_{scenario}_run{k}_markers.json"
    if not csvp.exists() or not mkp.exists():
        return None, None
    rows = list(csv.DictReader(open(csvp, encoding="utf-8")))
    markers = json.loads(mkp.read_text())
    return rows, markers


def fig_availability():
    FIG.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(3, 1, figsize=(8.2, 8.4), sharex=True)
    any_data = False
    for ax, (key, label, col) in zip(axes, SCEN):
        rows, mk = load_run(key, 1)
        if not rows:
            ax.text(0.5, 0.5, f"{label}\n(no data)", ha="center", va="center",
                    transform=ax.transAxes, fontsize=10)
            ax.set_ylabel("availability"); continue
        any_data = True
        a0 = mk["attack_start"]
        t = [float(r["epoch"]) - a0 for r in rows]
        ok = [int(r["ok"]) for r in rows]
        lat = [float(r["latency_ms"]) if int(r["ok"]) else None for r in rows]
        # 滾動可用率（視窗 5 樣本）
        win = 5
        roll = []
        for i in range(len(ok)):
            s = ok[max(0, i - win + 1):i + 1]
            roll.append(sum(s) / len(s) * 100)
        ax.step(t, roll, where="post", color=col, lw=1.8, label="availability %")
        ax.set_ylim(-5, 105); ax.set_ylabel("availability (%)", color=col)
        ax.tick_params(axis="y", labelcolor=col)
        # 攻擊窗
        ax.axvspan(0, mk["attack_stop"] - a0, color="#f2c6c6", alpha=0.35, label="attack")
        if mk.get("ban"):
            ax.axvline(mk["ban"] - a0, color="#8e44ad", ls="--", lw=1.4, label="ban")
        # 延遲（右軸）
        ax2 = ax.twinx()
        tv = [(tt, ll) for tt, ll in zip(t, lat) if ll is not None]
        if tv:
            ax2.plot([x[0] for x in tv], [x[1] for x in tv], ".", color="#555555",
                     ms=3, alpha=0.6, label="latency")
        ax2.set_ylabel("latency (ms)", color="#555555")
        ax2.tick_params(axis="y", labelcolor="#555555")
        ax.set_title(label, fontsize=10, loc="left")
        ax.grid(True, alpha=0.25)
    axes[-1].set_xlabel("time since attack start (s)")
    fig.suptitle("Service availability under SYN flood (3 defense scenarios)", fontsize=12)
    fig.tight_layout(rect=[0, 0, 1, 0.98])
    fig.savefig(FIG / "fig_availability.png", dpi=320, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote fig_availability.png (data={any_data})")


def fig_sensitivity():
    FIG.mkdir(parents=True, exist_ok=True)
    sp = RAW / "exp1_sensitivity.csv"
    if not sp.exists():
        print("no sensitivity data; skip"); return
    rows = list(csv.DictReader(open(sp, encoding="utf-8")))
    byatk = {}
    for r in rows:
        byatk.setdefault(r["attack"], []).append(r)
    fig, ax = plt.subplots(figsize=(7.6, 5.0))
    markers = {"syn_flood": "o", "ssh_net": "s", "icmp_flood": "^", "udp_flood": "D", "port_scan": "v"}
    for atk, rs in byatk.items():
        thr = THR.get(atk, 1)
        rs = [r for r in rs if r["target_level"]]
        rs.sort(key=lambda r: float(r["target_level"]))
        x = [float(r["target_level"]) / thr for r in rs]   # 以門檻正規化
        y = [float(r["detection_rate"]) * 100 for r in rs]
        ax.plot(x, y, marker=markers.get(atk, "o"), label=f"{atk} (thr={thr})", lw=1.6)
    ax.axvline(1.0, color="#999999", ls="--", lw=1.2)
    ax.text(1.02, 5, "threshold", color="#777777", fontsize=8)
    ax.set_xlabel("attack intensity / detection threshold")
    ax.set_ylabel("detection rate (%)")
    ax.set_ylim(-5, 105)
    ax.set_title("Detection sensitivity near threshold")
    ax.grid(True, alpha=0.3); ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG / "fig_sensitivity.png", dpi=320, bbox_inches="tight")
    plt.close(fig)
    print("wrote fig_sensitivity.png")


if __name__ == "__main__":
    fig_availability()
    fig_sensitivity()
