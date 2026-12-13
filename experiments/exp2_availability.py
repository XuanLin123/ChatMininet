#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exp2_availability.py - 實驗二：不同防禦情境下的服務可用性（表4-6）。

三情境（SYN flood 對目標 :8080；探針 h2→:8080，以 impact_probe.sh 量測）：
  no_defense   : 目標 syncookies=0（小 backlog），攻擊中、不封鎖
  host_defense : 目標 syncookies=1，攻擊中、不封鎖
  sdn_block    : 目標 syncookies=0，啟偵測，偵測到即封鎖來源

每情境重複 RUNS 次。每輪：before(10s) → 攻擊(during 15s) → after(12s)。
保存每輪 impact_probe CSV 與 攻擊/封鎖時戳到 thesis_export_v2/raw/，
並彙整 before/during/after 可用率與平均延遲到 tables/表4-6_服務可用性.csv。
"""
import csv
import json
import shutil
import sys
import time
from pathlib import Path

import lib_exp as L

TARGET = "192.168.20.100"
TARGET_NODE = "HTTP"
ATTACKER = "h1"
ATTACKER_IP = "192.168.10.10"
PORT = 8080
PROBE_NODE = "h2"
BEFORE, DURING, AFTER = 10, 15, 12
PROBE_DUR = BEFORE + DURING + AFTER + 5
IMPACT = L.ROOT / "scripts" / "attack" / "impact_probe.sh"
IMPACT_CSV = L.ROOT / "scripts" / "logs" / "impact_probe.csv"
RAW = L.ROOT / "thesis_export_v2" / "raw"
OUT_T = L.ROOT / "thesis_export_v2" / "tables"
RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 3


def set_syncookies(on):
    v = 1 if on else 0
    L.mx(TARGET_NODE, f"sysctl -w net.ipv4.tcp_syncookies={v}", timeout=10)
    if not on:   # 關閉時同時縮小半連接佇列，使 flood 能壓垮服務
        L.mx(TARGET_NODE, "sysctl -w net.ipv4.tcp_max_syn_backlog=8", timeout=10)
        L.mx(TARGET_NODE, "sysctl -w net.ipv4.somaxconn=8", timeout=10)
    else:
        L.mx(TARGET_NODE, "sysctl -w net.ipv4.tcp_max_syn_backlog=256", timeout=10)
        L.mx(TARGET_NODE, "sysctl -w net.ipv4.somaxconn=128", timeout=10)


def ensure_web():
    r = L.mx(TARGET_NODE, f"bash -c \"ss -ltn 2>/dev/null | grep -q ':{PORT} ' && echo UP || echo DOWN\"",
             timeout=10)
    if not (r.stdout and "UP" in r.stdout):
        L.mx(TARGET_NODE, f"python3 -m http.server {PORT}", bg=True)
        time.sleep(1.5)


def run_once(scenario, k):
    print(f"[{scenario} run {k}] 準備…", flush=True)
    L.clear_drop_flows(src_ip=ATTACKER_IP)
    set_syncookies(on=(scenario == "host_defense"))
    ensure_web()
    if scenario == "sdn_block":
        L.start_detector("guard", logdir=RAW)
        time.sleep(4)

    # 啟動探針（背景，自動跑 PROBE_DUR 秒）
    probe = L.mx(PROBE_NODE, f"bash {IMPACT} http://{TARGET}:{PORT}/ {PROBE_NODE} 1 {PROBE_DUR}",
                 bg=True)
    t_probe = time.time()
    time.sleep(BEFORE)

    t_atk = time.time()
    flood = L.mx(ATTACKER, f"timeout {DURING} hping3 -S -p {PORT} --flood {TARGET}", bg=True)
    t_ban = None
    if scenario == "sdn_block":
        offset = L.event_count()
        ev, t_detect = L.wait_for_event(
            offset, lambda e: e.get("attack_type") == "syn_flood" and e.get("src") == ATTACKER_IP,
            t_atk, DURING)
        if ev:
            L.ban_ip(ATTACKER_IP)
            L.wait_for_flow(f"nw_src={ATTACKER_IP}", time.time(), 5)
            t_ban = time.time()
            print(f"  偵測+封鎖於 t+{t_ban - t_atk:.2f}s", flush=True)
    # 等攻擊結束
    while time.time() < t_atk + DURING:
        time.sleep(0.5)
    L.sh(f"mx {ATTACKER} pkill -9 hping3 2>/dev/null")
    t_atk_stop = time.time()
    # after 階段
    time.sleep(AFTER)
    # 等探針寫完
    while time.time() < t_probe + PROBE_DUR + 2:
        time.sleep(0.5)

    # 保存 CSV + markers
    csv_out = RAW / f"exp2_{scenario}_run{k}.csv"
    try:
        shutil.copy(IMPACT_CSV, csv_out)
    except Exception as e:
        print(f"  [warn] copy CSV failed: {e}", flush=True)
    markers = {"scenario": scenario, "run": k, "probe_start": t_probe,
               "attack_start": t_atk, "attack_stop": t_atk_stop, "ban": t_ban,
               "before_s": BEFORE, "during_s": DURING, "after_s": AFTER}
    (RAW / f"exp2_{scenario}_run{k}_markers.json").write_text(json.dumps(markers, indent=2))

    if scenario == "sdn_block":
        L.stop_detector("guard")
    L.clear_drop_flows(src_ip=ATTACKER_IP)
    return csv_out, markers


def phase_stats(csv_path, markers):
    """回傳 (avail_before, avail_during, avail_after, mean_latency_ms_success)。"""
    rows = []
    with open(csv_path, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append(r)
    a0 = markers["attack_start"]; a1 = markers["attack_stop"]
    ph = {"before": [], "during": [], "after": []}
    lats = []
    for r in rows:
        ep = float(r["epoch"]); ok = int(r["ok"])
        if ok:
            lats.append(float(r["latency_ms"]))
        if ep < a0:
            ph["before"].append(ok)
        elif ep < a1:
            ph["during"].append(ok)
        else:
            ph["after"].append(ok)

    def avail(x):
        return (sum(x) / len(x) * 100) if x else None
    mlat = (sum(lats) / len(lats)) if lats else None
    return avail(ph["before"]), avail(ph["during"]), avail(ph["after"]), mlat


def main():
    RAW.mkdir(parents=True, exist_ok=True); OUT_T.mkdir(parents=True, exist_ok=True)
    scenarios = [("no_defense", "無防禦（關閉 SYN cookies）"),
                 ("host_defense", "主機防禦（開啟 SYN cookies）"),
                 ("sdn_block", "SDN 封鎖（偵測後封鎖來源）")]
    agg = {}
    try:
        for key, label in scenarios:
            runs_stat = []
            for k in range(1, RUNS + 1):
                csv_out, markers = run_once(key, k)
                b, d, a, ml = phase_stats(csv_out, markers)
                print(f"  [{key} run {k}] before={b} during={d} after={a} lat={ml}", flush=True)
                runs_stat.append((b, d, a, ml))
            agg[key] = (label, runs_stat)
    finally:
        L.stop_all_detectors()
        L.clear_drop_flows(src_ip=ATTACKER_IP)
        set_syncookies(on=True)   # 還原

    def avg(xs):
        xs = [x for x in xs if x is not None]
        return (sum(xs) / len(xs)) if xs else None

    with open(OUT_T / "表4-6_服務可用性.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["情境", "攻擊前可用率", "攻擊中可用率", "攻擊後可用率", "平均回應延遲（ms）", "重複次數"])
        for key, label in scenarios:
            if key not in agg:
                continue
            _, rs = agg[key]
            b = avg([x[0] for x in rs]); d = avg([x[1] for x in rs])
            a = avg([x[2] for x in rs]); ml = avg([x[3] for x in rs])
            w.writerow([label,
                        f"{b:.1f}%" if b is not None else "—",
                        f"{d:.1f}%" if d is not None else "—",
                        f"{a:.1f}%" if a is not None else "—",
                        f"{ml:.0f}" if ml is not None else "—",
                        len(rs)])
    print(f"[done] 寫入 {OUT_T/'表4-6_服務可用性.csv'}")


if __name__ == "__main__":
    main()
