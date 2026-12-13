#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lib_exp.py - 實驗共用函式：偵測器啟停、事件佇列監看、流表檢查、節點指令。

設計原則：不修改 scripts/monitor/* 的演算法與門檻；偵測器一律以「既有腳本 + 環境變數」
啟動。偵測器與封鎖腳本沿用專案預設 EVENT_FILE = scripts/logs/event_queue.jsonl。
"""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# 預設用執行本腳本的直譯器(建議在 venv 中以 sudo -E 執行);可用 EXP_PY 覆寫
PY = os.environ.get("EXP_PY", sys.executable)
EVENT_FILE = ROOT / "scripts" / "logs" / "event_queue.jsonl"
BRIDGE = "s1"

# 偵測器啟動規格：name -> (需要 sudo?, 指令 list, 環境變數)
DETECTORS = {
    # SYN flood(tcp/8080,門檻30) + SSH 連線速率(tcp/22,門檻10)，網路側 s1-eth3
    "guard": (True, ["bash", str(ROOT / "scripts/monitor/s1_guard_watch.sh")],
              {"MONITOR_IFACES": "s1-eth3"}),
    # ICMP/UDP flood + port scan，s1-eth3。以 sudo 執行使事件寫入與其他偵測器一致（root 寫入）
    "anomaly": (True, [PY, str(ROOT / "scripts/monitor/anomaly_watch.py")],
                {"ANOMALY_IFACE": "s1-eth3"}),
    # SQLi DPI（scapy 需 root）；依演練路徑用 s1-eth3（與 MCP start_sqli_ips 預設一致）
    "sqli": (True, [PY, str(ROOT / "scripts/monitor/sql_def.py")],
             {"SQLDEF_IFACE": "s1-eth3", "SQLDEF_HTTP_PORT": "80"}),
    # ARP spoofing（scapy 需 root），s1-eth2
    "arp": (True, [PY, str(ROOT / "scripts/monitor/arp_watch.py")],
            {"ARP_IFACE": "s1-eth2"}),
    # 真·SSH 爆破（讀認證 log）；node/file 由呼叫者以環境變數補上
    "sshlog": (True, [PY, str(ROOT / "scripts/monitor/ssh_log_watch.py")], {}),
}

_procs = {}


def now():
    return time.time()


def sh(cmd, check=False, capture=True, timeout=None):
    """執行 shell 字串。"""
    return subprocess.run(cmd, shell=True, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.STDOUT if capture else None,
                          check=check, timeout=timeout)


def mx(node, cmd, timeout=None, bg=False):
    """在 Mininet 節點命名空間內執行指令（mx 為系統工具）。"""
    full = f"mx {node} {cmd}"
    if bg:
        return subprocess.Popen(full, shell=True, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    return subprocess.run(full, shell=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout)


def start_detector(name, extra_env=None, logdir=None):
    need_sudo, cmd, env = DETECTORS[name]
    full = (["sudo", "-E"] if need_sudo else []) + cmd
    e = dict(os.environ)
    e.update(env)
    if extra_env:
        e.update(extra_env)
    logf = None
    if logdir:
        Path(logdir).mkdir(parents=True, exist_ok=True)
        logf = open(Path(logdir) / f"detector_{name}.log", "a")
    p = subprocess.Popen(full, env=e, cwd=str(ROOT),
                         stdout=(logf or subprocess.DEVNULL),
                         stderr=subprocess.STDOUT)
    _procs[name] = (p, logf)
    return p


def stop_detector(name):
    tup = _procs.pop(name, None)
    if not tup:
        return
    p, logf = tup
    # 偵測器多以 sudo 啟動子程序（tcpdump），需用 sudo 殺整個行程群
    try:
        subprocess.run(f"sudo kill -TERM -{p.pid} 2>/dev/null || sudo kill {p.pid} 2>/dev/null",
                       shell=True)
    except Exception:
        pass
    try:
        p.wait(timeout=5)
    except Exception:
        subprocess.run(f"sudo kill -9 {p.pid} 2>/dev/null", shell=True)
    if logf:
        logf.close()


def stop_all_detectors():
    for name in list(_procs.keys()):
        stop_detector(name)
    # 保險：清掉可能殘留的 tcpdump
    subprocess.run("sudo pkill -f 's1-eth3' 2>/dev/null; sudo pkill -f 'anomaly_watch' 2>/dev/null; "
                   "sudo pkill -f 'sql_def' 2>/dev/null; sudo pkill -f 'arp_watch' 2>/dev/null; "
                   "sudo pkill -f 's1_guard' 2>/dev/null; sudo pkill -f 'ssh_log_watch' 2>/dev/null",
                   shell=True)


def event_count():
    try:
        return sum(1 for _ in open(EVENT_FILE, "r", encoding="utf-8"))
    except FileNotFoundError:
        return 0


def read_events_from(line_offset):
    """讀取 event_queue.jsonl 自 line_offset（含）起的所有事件（parsed）。"""
    out = []
    try:
        with open(EVENT_FILE, "r", encoding="utf-8") as f:
            for i, line in enumerate(f):
                if i < line_offset:
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass
    return out


def wait_for_event(line_offset, match_fn, t_start, timeout):
    """輪詢 event_queue 直到出現符合 match_fn 的事件或逾時。
    回傳 (event or None, detect_wall_time or None)。"""
    deadline = t_start + timeout
    while now() < deadline:
        for ev in read_events_from(line_offset):
            if match_fn(ev):
                return ev, now()
        time.sleep(0.05)
    return None, None


def dump_drop_flows():
    r = sh(f"sudo ovs-ofctl -O OpenFlow13 dump-flows {BRIDGE}")
    return [ln for ln in (r.stdout or "").splitlines() if "actions=drop" in ln]


def flow_present(match_substr):
    for ln in dump_drop_flows():
        if match_substr in ln:
            return True
    return False


def wait_for_flow(match_substr, t_from, timeout):
    deadline = now() + timeout
    while now() < deadline:
        if flow_present(match_substr):
            return now()
        time.sleep(0.03)
    return None


def clear_drop_flows(src_ip=None, src_mac=None):
    """移除 s1 上的 drop 規則（重置試驗間狀態）。"""
    if src_ip:
        sh(f"sudo ovs-ofctl -O OpenFlow13 del-flows {BRIDGE} 'ip,nw_src={src_ip}'")
    if src_mac:
        sh(f"sudo ovs-ofctl -O OpenFlow13 del-flows {BRIDGE} 'dl_src={src_mac}'")
    if not src_ip and not src_mac:
        # 清掉所有 priority=65535 的 drop（保留 Faucet 正常流表）
        sh(f"sudo ovs-ofctl -O OpenFlow13 del-flows {BRIDGE} 'priority=65535'")


def ban_ip(ip, port=None):
    cmd = f"sudo bash {ROOT}/scripts/ban_handler.sh {ip}" + (f" {port}" if port else "")
    return sh(cmd)


def ban_mac(mac):
    return sh(f"sudo bash {ROOT}/scripts/ban_handler.sh {mac}")
