#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exp3_functional.py - 實驗三：功能驗證重跑並存檔原始事件。
  (1) 多來源 SYN flood（h1/h2/Border 同時）→ 期望三來源各一筆 syn_flood 事件
  (2) nmap 連接埠掃描 → 期望 port_scan 事件（相異埠數）
原始事件片段存到 thesis_export_v2/raw/。
"""
import json
import time
from pathlib import Path

import lib_exp as L

TARGET = "192.168.20.100"
RAW = L.ROOT / "thesis_export_v2" / "raw"


def snapshot(offset, label):
    evs = L.read_events_from(offset)
    out = RAW / f"exp3_{label}.jsonl"
    with open(out, "w", encoding="utf-8") as f:
        for e in evs:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return evs, out


def multi_flood():
    print("== (1) 多來源 SYN flood h1/h2/Border → :8080 ==", flush=True)
    L.clear_drop_flows()
    L.start_detector("guard", logdir=RAW)
    time.sleep(4)
    offset = L.event_count()
    L.sh(f"bash {L.ROOT}/scripts/attack/multi_flood.sh {TARGET} 8080 8 h1 h2 Border")
    time.sleep(3)
    evs, out = snapshot(offset, "multi_flood")
    syn = [e for e in evs if e.get("attack_type") == "syn_flood"]
    srcs = sorted({e["src"] for e in syn})
    print(f"  syn_flood 事件 {len(syn)} 筆，來源：{srcs}", flush=True)
    L.stop_detector("guard"); L.stop_all_detectors()
    L.sh("mx h1 pkill -9 hping3 2>/dev/null; mx h2 pkill -9 hping3 2>/dev/null; mx Border pkill -9 hping3 2>/dev/null")
    return {"events": len(syn), "sources": srcs, "raw": str(out)}


def nmap_scan():
    print("== (2) nmap 連接埠掃描 ==", flush=True)
    L.start_detector("anomaly", logdir=RAW)
    time.sleep(5)
    offset = L.event_count()
    L.sh(f"bash {L.ROOT}/scripts/attack/port_scan.sh h1 {TARGET} 1-200")
    time.sleep(3)
    evs, out = snapshot(offset, "nmap_scan")
    ps = [e for e in evs if e.get("attack_type") == "port_scan"]
    print(f"  port_scan 事件 {len(ps)} 筆：{ps}", flush=True)
    L.stop_detector("anomaly"); L.stop_all_detectors()
    return {"events": len(ps), "detail": ps, "raw": str(out)}


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    res = {}
    try:
        res["multi_flood"] = multi_flood()
        time.sleep(3)
        res["nmap_scan"] = nmap_scan()
    finally:
        L.stop_all_detectors()
        L.clear_drop_flows()
    (RAW / "exp3_summary.json").write_text(json.dumps(res, ensure_ascii=False, indent=2))
    print("[done]", json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
