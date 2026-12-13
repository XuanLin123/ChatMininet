#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exp1_detection.py - 實驗一：各類攻擊偵測成效（表4-5）。

對單一攻擊類型，跑指定模式的試驗並逐試驗存檔：
  mode=strong : 遠超門檻的攻擊，算偵測率/延遲（正向試驗）
  mode=normal : 良性流量、無攻擊，算誤報率（負向試驗）
  mode=near   : 近門檻掃描（敏感度圖用），逐強度各跑數次

用法:
  sudo-less 執行即可（內部對需要的動作自行 sudo）：
  ~/Desktop/myenv/bin/python3 experiments/exp1_detection.py <attack> <mode> <trials>
  attack ∈ {syn_flood,icmp_flood,udp_flood,port_scan,ssh_net,arp_spoof,sqli}

輸出：experiments/results/exp1_<attack>_<mode>.csv（逐試驗），stdout 印摘要。
"""
import csv
import json
import os
import sys
import time
from pathlib import Path

import lib_exp as L

TARGET = "192.168.20.100"      # HTTP 節點
# 攻擊者可經環境變數切換（內部 h1 / 外部 client_ext），輸出檔以 origin 標記區分。
ATTACKER = os.getenv("EXP_ATTACKER", "h1")
ATTACKER_IP = os.getenv("EXP_ATTACKER_IP", "192.168.10.10")
ORIGIN = os.getenv("EXP_ORIGIN", "int")        # int=內部, ext=外部
OSUF = "" if ORIGIN == "int" else f"_{ORIGIN}"  # 內部維持原檔名
GW = "192.168.10.1"            # s1 的 VLAN10 閘道 VIP（ARP 冒充對象）
VICTIM2 = "192.168.10.11"      # h2
RESULTS = L.ROOT / "experiments" / "results"
RAWDIR = L.ROOT / "experiments" / "raw"

STRONG_DUR = 6                 # 強攻擊持續秒
DETECT_TIMEOUT = STRONG_DUR + 6
NORMAL_DUR = 20                # 負向試驗良性流量秒


def ensure_listener(node, port):
    """在節點起一個 http.server（若未起）。回傳 Popen 或 None。"""
    # 檢查是否已有在聽
    r = L.mx(node, f"bash -c \"ss -ltn 2>/dev/null | grep -q ':{port} ' && echo UP || echo DOWN\"",
             timeout=10)
    if r.stdout and "UP" in r.stdout:
        return None
    p = L.mx(node, f"python3 -m http.server {port}", bg=True)
    time.sleep(1.5)
    return p


# ----------------------------------------------------------------- 攻擊定義
def atk_rate(proto_args, port, rate=None, dur=STRONG_DUR, flood=False):
    if flood:
        cmd = f"timeout {dur} hping3 {proto_args} {('-p '+str(port)) if port else ''} --flood {TARGET}"
    else:
        us = int(1_000_000 / rate)
        cmd = f"timeout {dur} hping3 {proto_args} {('-p '+str(port)) if port else ''} -i u{us} {TARGET}"
    return cmd


def match_type_src(atype, src):
    return lambda ev: ev.get("attack_type") == atype and ev.get("src") == src


# attack -> config
def get_config(attack):
    if attack == "syn_flood":
        return dict(detectors=["guard"], atype="syn_flood", src=ATTACKER_IP,
                    strong=lambda: atk_rate("-S", 8080, flood=True),
                    near=lambda r: atk_rate("-S", 8080, rate=r, dur=8),
                    thr=30, ban=("ip", ATTACKER_IP), reset_gap=3, restart=True,
                    normal=lambda: L.mx("h2", f"bash -c 'for i in $(seq 1 150); do "
                                        f"(echo > /dev/tcp/{TARGET}/8080) 2>/dev/null; sleep 0.2; done'",
                                        bg=True))
    if attack == "ssh_net":
        return dict(detectors=["guard"], atype="ssh_brute", src=ATTACKER_IP,
                    strong=lambda: atk_rate("-S", 22, flood=True),
                    near=lambda r: atk_rate("-S", 22, rate=r, dur=8),
                    thr=10, ban=("ip", ATTACKER_IP), reset_gap=3, restart=True,
                    normal=lambda: L.mx("h2", f"bash -c 'for i in $(seq 1 60); do "
                                        f"(echo > /dev/tcp/{TARGET}/22) 2>/dev/null; sleep 0.5; done'",
                                        bg=True))
    if attack == "icmp_flood":
        return dict(detectors=["anomaly"], atype="icmp_flood", src=ATTACKER_IP,
                    strong=lambda: atk_rate("--icmp", None, flood=True),
                    near=lambda r: atk_rate("--icmp", None, rate=r, dur=8),
                    thr=50, ban=("ip", ATTACKER_IP), reset_gap=12, restart=False,
                    normal=lambda: L.mx("h2", f"ping -i 0.2 -w {NORMAL_DUR} {TARGET}", bg=True))
    if attack == "udp_flood":
        return dict(detectors=["anomaly"], atype="udp_flood", src=ATTACKER_IP,
                    strong=lambda: atk_rate("--udp", 53, flood=True),
                    near=lambda r: atk_rate("--udp", 53, rate=r, dur=8),
                    thr=100, ban=("ip", ATTACKER_IP), reset_gap=12, restart=False,
                    normal=lambda: L.mx("h2", f"bash -c 'timeout {NORMAL_DUR} hping3 --udp -p 53 "
                                        f"-i u20000 {TARGET}'", bg=True))  # ~50/s < 100
    if attack == "port_scan":
        return dict(detectors=["anomaly"], atype="port_scan", src=ATTACKER_IP,
                    # --max-rate 讓掃描分散到數秒（避免 0.16s 爆發在 tcpdump 就緒前掃完）
                    strong=lambda: f"nmap -sS -T4 -n -Pn --max-rate 120 -p 1-200 {TARGET}",
                    near=lambda n: f"nmap -sS -T4 -n -Pn --max-rate 60 -p 1-{n} {TARGET}",
                    thr=20, ban=None, reset_gap=12, restart=False,
                    normal=lambda: L.mx("h2", f"bash -c 'for p in 80 443 22 8080; do "
                                        f"(echo > /dev/tcp/{TARGET}/$p) 2>/dev/null; sleep 1; done'",
                                        bg=True))
    if attack == "arp_spoof":
        h1mac = L.mx("h1", "cat /sys/class/net/h1-eth0/address").stdout.strip()
        return dict(detectors=["arp"], atype="arp_spoof", src=GW,
                    strong=lambda: f"{L.PY} {L.ROOT}/scripts/attack/arp_spoof.py {VICTIM2} {GW} 10",
                    near=None, thr=None, ban=("mac_fixed", h1mac), reset_gap=3, restart=True,
                    pre=lambda: L.sh(f"mx h1 pkill -9 -f arp_spoof.py 2>/dev/null; "
                                     f"mx h1 ip neigh flush all 2>/dev/null; "
                                     f"mx h2 ip neigh flush all 2>/dev/null"),
                    seed=lambda: L.mx("h2", f"ping -c2 -W2 {GW}", timeout=6),
                    normal=lambda: L.mx("h2", f"ping -i 0.5 -w {NORMAL_DUR} {GW}", bg=True))
    if attack == "sqli":
        # 以 URL 編碼的 GET 注入：%27%20OR 命中 sql_def 關鍵字，且無引號可避免 mx 的 eval 吃掉引號、
        # 注入在 HTTP 請求首包即送出，偵測最可靠。(等義於 ?username=' OR '1'='1)
        return dict(detectors=["sqli"], atype="sqli", src=ATTACKER_IP,
                    strong=lambda: (f"curl -s -m3 -o /dev/null "
                                    f"http://{TARGET}:80/login.php?username=%27%20OR%20%271%27%3D%271&password=x"),
                    near=None, thr=None, ban=("ip", ATTACKER_IP), reset_gap=3, restart=True,
                    need_listener=("HTTP", 80),
                    normal=lambda: L.mx(ATTACKER, f"bash -c 'for i in $(seq 1 12); do "
                                        f"curl -s -m2 -o /dev/null "
                                        f"http://{TARGET}:80/login.php?username=user$i\\&password=pass$i; "
                                        f"sleep 2; done'", bg=True))
    raise SystemExit(f"unknown attack {attack}")


def run_positive_trial(cfg, strength_cmd, metric_target=None):
    """跑一次正向試驗，回傳 dict。"""
    atype, src = cfg["atype"], cfg["src"]
    # 試驗前清理（如 arp：殺殘留攻擊、flush ARP 快取）
    if cfg.get("pre"):
        cfg["pre"]()
    # 重置：清掉該來源的 drop 規則
    if cfg.get("ban") and cfg["ban"][0] == "ip":
        L.clear_drop_flows(src_ip=cfg["ban"][1] or src)
    # 需逐試驗重啟的偵測器（arp/sqli）
    if cfg.get("restart"):
        for d in cfg["detectors"]:
            L.start_detector(d, logdir=RAWDIR)
        time.sleep(3.0)   # 等 scapy sniff 起來
    if cfg.get("seed"):
        cfg["seed"]()
        time.sleep(1.0)
    if cfg.get("need_listener"):
        ensure_listener(*cfg["need_listener"])

    offset = L.event_count()
    t0 = L.now()
    # 發動攻擊（背景並行，才能同時輪詢事件、量到真實偵測延遲）
    atk = L.mx(ATTACKER, strength_cmd, bg=True)
    # 等事件
    ev, t_detect = L.wait_for_event(offset, match_type_src(atype, src), t0, DETECT_TIMEOUT)
    outcome = "TP" if ev else "FN"
    detect_lat = (t_detect - t0) if ev else None

    # 封鎖生效延遲（有 ban 的攻擊）
    mitig_lat = None
    if ev and cfg.get("ban"):
        bkind, bval = cfg["ban"]
        if bkind == "ip":
            ip = bval or src
            # 人工/agent 決策以即時觸發模擬（量系統延遲）
            L.ban_ip(ip)
            t_rule = L.wait_for_flow(f"nw_src={ip}", t_detect, 5)
            mitig_lat = (t_rule - t_detect) if t_rule else None
        elif bkind == "mac":
            mac = ev.get("mac")
            if mac:
                L.ban_mac(mac)
                t_rule = L.wait_for_flow(f"dl_src={mac}", t_detect, 5)
                mitig_lat = (t_rule - t_detect) if t_rule else None
        elif bkind == "mac_fixed":
            # 封鎖已知攻擊者 MAC（避免 arp 偵測器方向性把真閘道 MAC 當成冒充者而誤封）
            mac = bval
            L.ban_mac(mac)
            t_rule = L.wait_for_flow(f"dl_src={mac}", t_detect, 5)
            mitig_lat = (t_rule - t_detect) if t_rule else None
    # sqli 為自動封鎖：直接量規則出現
    if ev and atype == "sqli":
        t_rule = L.wait_for_flow(f"nw_src={src}", t_detect, 5)
        mitig_lat = (t_rule - t_detect) if t_rule else None

    # 收掉可能仍在跑的攻擊工具（flood 類），避免溢到下一試驗
    L.sh(f"mx {ATTACKER} pkill -9 hping3 2>/dev/null; mx {ATTACKER} pkill -9 nmap 2>/dev/null")

    # 量測指標（事件內 pps / distinct_ports）
    measured = None
    if ev:
        measured = ev.get("pps", ev.get("distinct_ports", ev.get("fails")))

    # 關閉逐試驗重啟的偵測器
    if cfg.get("restart"):
        for d in cfg["detectors"]:
            L.stop_detector(d)

    return dict(outcome=outcome, detect_latency_s=detect_lat, mitig_latency_s=mitig_lat,
                measured=measured, target=metric_target, event=json.dumps(ev) if ev else "")


def run_negative_trial(cfg):
    """良性流量、無攻擊；FP=期間出現該類型事件。"""
    atype, src = cfg["atype"], cfg["src"]
    if cfg.get("pre"):
        cfg["pre"]()
    if cfg.get("restart"):
        for d in cfg["detectors"]:
            L.start_detector(d, logdir=RAWDIR)
        time.sleep(3.0)
    if cfg.get("seed"):
        cfg["seed"](); time.sleep(1.0)
    if cfg.get("need_listener"):
        ensure_listener(*cfg["need_listener"])
    offset = L.event_count()
    t0 = L.now()
    p = cfg["normal"]()           # 背景良性流量
    # 等良性流量期間是否誤觸（以良性來源 h2 或 attacker 比對該類型）
    fp = False
    deadline = t0 + NORMAL_DUR
    while L.now() < deadline:
        for ev in L.read_events_from(offset):
            if ev.get("attack_type") == atype:
                fp = True
        time.sleep(0.3)
    try:
        if p: p.terminate()
    except Exception:
        pass
    if cfg.get("restart"):
        for d in cfg["detectors"]:
            L.stop_detector(d)
    return dict(outcome="FP" if fp else "TN")


def main():
    attack = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "strong"
    trials = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    cfg = get_config(attack)
    RESULTS.mkdir(parents=True, exist_ok=True)

    # 非重啟型偵測器：整批開頭啟動一次
    if not cfg.get("restart"):
        for d in cfg["detectors"]:
            L.start_detector(d, logdir=RAWDIR)
        print(f"[init] detectors {cfg['detectors']} 啟動，暖機 5s…", flush=True)
        time.sleep(5)
        if cfg.get("need_listener"):
            ensure_listener(*cfg["need_listener"])

    rows = []
    try:
        if mode == "strong":
            for i in range(1, trials + 1):
                r = run_positive_trial(cfg, cfg["strong"]())
                r["trial"] = i
                rows.append(r)
                print(f"[strong {i}/{trials}] {r['outcome']} detect={r['detect_latency_s']} "
                      f"mitig={r['mitig_latency_s']} measured={r['measured']}", flush=True)
                time.sleep(cfg["reset_gap"])
        elif mode == "normal":
            for i in range(1, trials + 1):
                r = run_negative_trial(cfg)
                r["trial"] = i
                rows.append(r)
                print(f"[normal {i}/{trials}] {r['outcome']}", flush=True)
                time.sleep(3)
        elif mode == "near":
            if not cfg.get("near"):
                print(f"[skip] {attack} 不適用近門檻（二元偵測）", flush=True)
                return
            thr = cfg["thr"]
            if attack == "port_scan":
                levels = [5, 10, 15, 18, 20, 22, 30, 50]
            else:
                levels = [round(thr * m) for m in (0.5, 0.75, 0.9, 1.1, 1.5, 2.0)]
            reps = trials
            for lv in levels:
                for i in range(1, reps + 1):
                    r = run_positive_trial(cfg, cfg["near"](lv), metric_target=lv)
                    r["trial"] = f"{lv}-{i}"
                    rows.append(r)
                    print(f"[near lv={lv} {i}/{reps}] {r['outcome']} "
                          f"measured={r['measured']}", flush=True)
                    time.sleep(cfg["reset_gap"])
    finally:
        if not cfg.get("restart"):
            for d in cfg["detectors"]:
                L.stop_detector(d)
        L.stop_all_detectors()

    out = RESULTS / f"exp1_{attack}_{mode}{OSUF}.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["trial", "outcome", "detect_latency_s",
                                          "mitig_latency_s", "measured", "target", "event"])
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in w.fieldnames})
    print(f"[done] 寫入 {out}（{len(rows)} 列）", flush=True)


if __name__ == "__main__":
    main()
