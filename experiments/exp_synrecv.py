#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Task 2：驗證「SDN 封鎖後服務仍中斷約 8 秒」的主因。
假設：封鎖前半開連線佇列(SYN queue, backlog=8)已被填滿；封鎖雖擋掉攻擊者新封包，
      但佇列內既有的 SYN-RECV 項目要等 SYN-ACK 重送逾時才釋放，期間新的正常 SYN 進不來 → 持續中斷。

作法（sdn_block 情境）：HTTP 節點 syncookies=0、backlog=8，起 http.server:8080；
  h1 SYN flood → guard 偵測 → 封鎖來源 IP；全程每秒記錄：
    - HTTP 節點 :8080 的 SYN-RECV 數（讀 /proc/net/tcp，st=03、local port=0x1F90；該節點無 ss）
    - h2→:8080 可用性探針（connect-timeout 1s）
  標記 attack_start / detect / ban / 首次恢復，輸出 CSV+markers 到 thesis_export_v2/raw/。

用法：sudo ~/Desktop/myenv/bin/python3 experiments/exp_synrecv.py
"""
import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib_exp as L  # noqa: E402

TARGET = "192.168.20.100"
TARGET_NODE = "HTTP"
ATTACKER = "h1"
ATTACKER_IP = "192.168.10.10"
PROBE_NODE = "h2"
PORT = 8080
PORT_HEX = f"{PORT:04X}"  # 1F90
RAW = L.ROOT / "thesis_export_v2" / "raw"

samples = []        # (epoch, synrecv, estab, probe_ok, probe_ms)
markers = {}
_stop = threading.Event()


def count_synrecv():
    """讀 HTTP 節點 /proc/net/tcp，回傳 (SYN_RECV 數, ESTABLISHED 數) for :8080。"""
    r = L.mx(TARGET_NODE, "cat /proc/net/tcp", timeout=4)
    sr = es = 0
    for line in r.stdout.splitlines()[1:]:
        f = line.split()
        if len(f) < 4:
            continue
        local = f[1]            # IP:PORT(hex)
        st = f[3]
        if local.endswith(":" + PORT_HEX):
            if st == "03":      # TCP_SYN_RECV
                sr += 1
            elif st == "01":    # ESTABLISHED
                es += 1
    return sr, es


def probe():
    """h2→:8080 探針，用 curl 回傳碼判定（避免 -w 格式字串經 mx 被吃掉）。回傳 (ok, ms)。"""
    t0 = time.time()
    r = L.mx(PROBE_NODE,
             f"curl -s -o /dev/null --connect-timeout 1 --max-time 2 http://{TARGET}:{PORT}/",
             timeout=4)
    ms = (time.time() - t0) * 1000.0
    return (1 if r.returncode == 0 else 0), ms


def sampler():
    while not _stop.is_set():
        t0 = time.time()
        sr, es = count_synrecv()
        ok, ms = probe()
        samples.append((time.time(), sr, es, ok, ms))
        dt = time.time() - t0
        if dt < 0.5:
            time.sleep(0.5 - dt)


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    print("[setup] 起 http.server:8080、syncookies=0、backlog=8（sdn_block 情境）", flush=True)
    L.mx(TARGET_NODE, "sysctl -w net.ipv4.tcp_syncookies=0", timeout=8)
    L.mx(TARGET_NODE, "sysctl -w net.ipv4.tcp_max_syn_backlog=8", timeout=8)
    L.mx(TARGET_NODE, "pkill -f 'http.server' 2>/dev/null")
    time.sleep(1)
    L.mx(TARGET_NODE, f"python3 -m http.server {PORT}", bg=True)
    time.sleep(2)
    synack_retries = L.mx(TARGET_NODE, "cat /proc/sys/net/ipv4/tcp_synack_retries", timeout=4).stdout.strip()
    print(f"[setup] tcp_synack_retries={synack_retries}", flush=True)

    print("[setup] 起 guard 偵測器", flush=True)
    L.clear_drop_flows()
    L.start_detector("guard")
    time.sleep(4)

    th = threading.Thread(target=sampler, daemon=True)
    th.start()

    print("[phase] 基線 6s", flush=True)
    time.sleep(6)

    off = L.event_count()
    markers["attack_start"] = time.time()
    print("[phase] 發動 SYN flood（h1→:8080）", flush=True)
    L.mx(ATTACKER, f"timeout 60 hping3 -S -p {PORT} --flood {TARGET}", bg=True)

    # 等 guard 事件
    ev = L.wait_for_event(off, lambda e: e.get("attack_type") == "syn_flood", markers["attack_start"], timeout=20)
    if ev:
        markers["detect"] = time.time()
        print(f"[detect] 偵測到 syn_flood（+{markers['detect']-markers['attack_start']:.2f}s）→ 封鎖來源", flush=True)
        L.ban_ip(ATTACKER_IP)
        markers["ban"] = time.time()
        L.wait_for_flow(f"nw_src={ATTACKER_IP}", markers["ban"], timeout=5)
        print(f"[ban] drop 規則生效（+{markers['ban']-markers['attack_start']:.2f}s）", flush=True)
    else:
        print("[warn] 未偵測到事件", flush=True)

    print("[phase] 封鎖後持續取樣 30s（觀察 SYN-RECV 釋放與服務恢復）", flush=True)
    time.sleep(30)

    _stop.set()
    th.join(timeout=5)
    L.mx(ATTACKER, "pkill -9 hping3 2>/dev/null")
    L.stop_detector("guard")
    L.clear_drop_flows()
    L.mx(TARGET_NODE, "sysctl -w net.ipv4.tcp_syncookies=1", timeout=8)

    # 寫檔
    csvp = RAW / "exp_synrecv_sdn_block.csv"
    with open(csvp, "w") as f:
        f.write("epoch,rel_s,synrecv,established,probe_ok,probe_ms\n")
        t0 = markers["attack_start"]
        for ep, sr, es, ok, ms in samples:
            f.write(f"{ep:.3f},{ep-t0:.2f},{sr},{es},{ok},{ms:.1f}\n")
    (RAW / "exp_synrecv_markers.json").write_text(json.dumps(
        {"synack_retries": synack_retries, **markers}, indent=2))

    # 分析
    t0 = markers["attack_start"]
    ban = markers.get("ban")
    print("\n==== 分析 ====", flush=True)
    print(f"synack_retries={synack_retries}", flush=True)
    if ban:
        print(f"ban 於 +{ban-t0:.2f}s", flush=True)
        after = [(ep, sr, ok) for ep, sr, es, ok, ms in samples if ep >= ban]
        # 首次封鎖後恢復（連續 2 次 ok）
        recov = None
        for i in range(len(after) - 1):
            if after[i][2] == 1 and after[i + 1][2] == 1:
                recov = after[i][0]
                break
        if recov:
            print(f"封鎖後首次穩定恢復：+{recov-t0:.2f}s（距 ban {recov-ban:.2f}s）", flush=True)
        # SYN-RECV 降到 0 的時間
        drained = next((ep for ep, sr, ok in after if sr == 0), None)
        if drained:
            print(f"SYN-RECV 清空：+{drained-t0:.2f}s（距 ban {drained-ban:.2f}s）", flush=True)
        print(f"ban 當下 SYN-RECV={next((sr for ep,sr,ok in after), '?')}", flush=True)
    print(f"\nCSV: {csvp}", flush=True)


if __name__ == "__main__":
    main()
