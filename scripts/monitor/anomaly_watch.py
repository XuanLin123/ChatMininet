#!/usr/bin/env python3
"""anomaly_watch.py - 統一的流量異常偵測器（補 SYN 偵測器之外的手法）。

一支涵蓋三種（避免 icmp/udp 各寫一支造成雜）：
  - ICMP flood   : 每來源 ICMP 封包速率 > ICMP_THRESH/s
  - UDP flood    : 每來源 UDP  封包速率 > UDP_THRESH/s
  - Port scan    : 每來源在 SCAN_WINDOW 秒內觸及的相異目的埠 > SCAN_PORTS

偵測到就寫一筆事件到 event_queue.jsonl（attack_type 對應），走與 syn/ssh/sqli 同一條
告警/封鎖管線。預設監聽 s1-eth3（受害者側，外部+內部攻擊都看得到）。

Env: ANOMALY_IFACE, ICMP_THRESH, UDP_THRESH, SCAN_PORTS, SCAN_WINDOW, EVENT_FILE
"""
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

IFACE       = os.getenv("ANOMALY_IFACE", "s1-eth3")
ICMP_THRESH = int(os.getenv("ICMP_THRESH", "50"))
UDP_THRESH  = int(os.getenv("UDP_THRESH", "100"))
SCAN_PORTS  = int(os.getenv("SCAN_PORTS", "20"))
SCAN_WINDOW = int(os.getenv("SCAN_WINDOW", "5"))
EVENT_FILE  = Path(os.getenv("EVENT_FILE", Path(__file__).resolve().parents[1] / "logs" / "event_queue.jsonl"))
COOLDOWN    = 10   # 同一來源同一類型，幾秒內不重覆發事件

SRC_RE  = re.compile(r"IP (\d{1,3}(?:\.\d{1,3}){3})(?:\.(\d+))? > (\d{1,3}(?:\.\d{1,3}){3})(?:\.(\d+))?:")


def emit(attack_type, src, detail):
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attack_type": attack_type,
          "src": src, "iface": IFACE, "auto_blocked": False, "action": "ban_pending", **detail}
    try:
        EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(EVENT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")
    except Exception as e:
        print(f"[WARN] emit failed: {e}", flush=True)


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    # -q：只印傳輸層協定名 (UDP/ICMP/tcp)，否則知名埠會被解碼成應用層名 (如 53→domain) 導致比對失敗
    cmd = ["sudo", "stdbuf", "-oL", "tcpdump", "-nn", "-tt", "-U", "-q", "-i", IFACE,
           "icmp or udp or (tcp[13] & 2 != 0)"]
    print(f"[anomaly_watch] iface={IFACE} icmp>{ICMP_THRESH}/s udp>{UDP_THRESH}/s "
          f"scan>{SCAN_PORTS}ports/{SCAN_WINDOW}s", flush=True)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    cur_sec = 0
    icmp = {}                 # src -> count (本秒)
    udp = {}                  # src -> count (本秒)
    scan = {}                 # src -> {dstport: last_ts}
    last_emit = {}            # (type,src) -> ts

    def armed(t, s):
        return time.time() - last_emit.get((t, s), 0) > COOLDOWN

    def fire(t, s, detail):
        if armed(t, s):
            emit(t, s, detail)
            last_emit[(t, s)] = time.time()
            print(f"[ALERT] {t} {s} {detail}", flush=True)

    for line in proc.stdout:
        m = SRC_RE.search(line)
        if not m:
            continue
        src, _, dst, dport = m.group(1), m.group(2), m.group(3), m.group(4)
        t = int(float(line.split()[0]))
        if cur_sec == 0:
            cur_sec = t
        # 每秒結算 flood
        if t > cur_sec:
            for s, c in icmp.items():
                if c > ICMP_THRESH:
                    fire("icmp_flood", s, {"pps": c, "threshold": ICMP_THRESH})
            for s, c in udp.items():
                if c > UDP_THRESH:
                    fire("udp_flood", s, {"pps": c, "threshold": UDP_THRESH})
            icmp.clear(); udp.clear()
            cur_sec = t

        if "ICMP echo request" in line:   # 只計 request，避免把受害者的 echo reply 當成攻擊來源
            icmp[src] = icmp.get(src, 0) + 1
        elif "UDP" in line:
            udp[src] = udp.get(src, 0) + 1
        elif dport and "ICMP" not in line:   # TCP SYN → port scan 統計
            d = scan.setdefault(src, {})
            d[dport] = t
            # 清掉視窗外的埠
            for p in [p for p, ts in d.items() if t - ts > SCAN_WINDOW]:
                del d[p]
            if len(d) > SCAN_PORTS:
                fire("port_scan", src, {"distinct_ports": len(d), "window_s": SCAN_WINDOW,
                                        "threshold": SCAN_PORTS})
                d.clear()


if __name__ == "__main__":
    try:
        main()
    finally:
        subprocess.run(["sudo", "pkill", "-f", f"tcpdump -nn -tt -U -i {IFACE} icmp or udp"],
                       stdin=subprocess.DEVNULL)
