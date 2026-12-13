#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
監控實時展示：製造「基線 → 攻擊尖峰 → 回復」三階段流量，
讓 Prometheus/Grafana 的時間序列呈現可見的攻擊與偵測尖峰（供論文監控章截圖）。

需求：run_headless.py 已在跑（Faucet + 拓樸）；監控堆疊已 up。
用法：sudo ~/Desktop/myenv/bin/python3 experiments/monitoring/live_demo.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib_exp as L  # noqa: E402

ATTACKER = "h1"
TARGET = "192.168.20.100"


def phase(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main():
    phase("啟動偵測器 guard + anomaly …")
    L.start_detector("guard")
    L.start_detector("anomaly")
    time.sleep(4)

    phase("階段一：基線（15s，無攻擊）")
    time.sleep(15)

    phase("階段二：攻擊尖峰（SYN flood + ICMP flood，40s；中段加一次 port scan）")
    # 背景同時發動 SYN flood（tcp/8080，guard）與 ICMP flood（anomaly）
    L.mx(ATTACKER, f"timeout 40 hping3 -S -p 8080 --flood {TARGET}", bg=True)
    L.mx(ATTACKER, f"timeout 40 hping3 --icmp --flood {TARGET}", bg=True)
    time.sleep(18)
    phase("  …中段 port scan（nmap -sS 1-200）")
    L.mx(ATTACKER, f"nmap -sS -T4 -n -Pn --max-rate 120 -p 1-200 {TARGET}")
    time.sleep(22)

    phase("收攻擊工具")
    L.sh(f"mx {ATTACKER} pkill -9 hping3 2>/dev/null; mx {ATTACKER} pkill -9 nmap 2>/dev/null")

    phase("階段三：回復（25s）")
    time.sleep(25)

    phase("停偵測器（保留 log 與事件）")
    L.stop_detector("guard")
    L.stop_detector("anomaly")
    phase("完成。Grafana 時間窗內應可見攻擊尖峰與回落。")


if __name__ == "__main__":
    main()
