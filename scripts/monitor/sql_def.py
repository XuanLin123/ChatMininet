#!/usr/bin/env python3
"""sql_def.py - 以 scapy 監看 HTTP 流量，偵測 SQL injection 特徵並在 s1 下 drop 規則封鎖來源（IPS）。

需 root 執行（scapy 需要）。偵測對 Web 伺服器 (預設 port 80) 的請求 payload，
命中特徵即對該來源 IP 下 OVS drop flow（hard_timeout 會每次刷新）。

環境變數：
  SQLDEF_IFACE   監聽介面（預設 s1-eth1，即 Border 側上行；只攔得到外部來源的攻擊）
  SQLDEF_BRIDGE  OVS bridge（預設 s1）
  SQLDEF_BAN     封鎖秒數（預設 60）
  SQLDEF_HTTP_PORT  要檢查的目的埠（預設 80）
"""
import json
import os
import sys
import subprocess
import time
from pathlib import Path

try:
    from scapy.layers.inet import TCP, IP
    from scapy.packet import Raw
    from scapy.sendrecv import sniff
except ImportError:
    from scapy.all import sniff, TCP, IP, Raw  # noqa

SNIFF_IFACE = os.getenv("SQLDEF_IFACE", "s1-eth1")
BRIDGE      = os.getenv("SQLDEF_BRIDGE", "s1")
BAN_TIMEOUT = int(os.getenv("SQLDEF_BAN", "60"))
HTTP_PORT   = int(os.getenv("SQLDEF_HTTP_PORT", "80"))
PRIORITY    = 65535
EVENT_FILE  = Path(os.getenv("EVENT_FILE", Path(__file__).resolve().parents[1] / "logs" / "event_queue.jsonl"))

# 回應政策：SQLi 屬「高危 + 特徵式高信心」→ 預設自動封鎖 (auto-block)。
# 設 SQLDEF_AUTO_BLOCK=0 可改成只告警、交由人工/agent 確認 (與 SYN/SSH 一致)。
AUTO_BLOCK  = os.getenv("SQLDEF_AUTO_BLOCK", "1") not in ("0", "false", "False", "")

_ALERTED = set()   # 已發過告警事件的來源 IP

SQLI_KEYWORDS = [
    b"' OR '1'='1", b"' OR 1=1", b"UNION SELECT",
    b"information_schema", b"--", b"%27%20OR", b"admin' #",
]


def emit_event(src_ip, port, auto_blocked):
    """寫一筆事件到共用佇列，讓 alert_worker.py 發 Telegram 告警（與 syn/ssh 同管線）。
    auto_blocked=True 表示已依高危政策自動封鎖，告警僅為通知。"""
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attack_type": "sqli",
          "port": port, "src": src_ip, "pps": 0, "threshold": 0, "iface": SNIFF_IFACE,
          "auto_blocked": auto_blocked, "action": "ban_pending"}
    try:
        EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(EVENT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")
    except Exception as e:
        print(f"[WARN] emit_event failed: {e}", flush=True)


def block_attacker(src_ip, dst_port=None):
    print(f"🚨 [ALERT] Blocking {src_ip} and refreshing timeout...", flush=True)
    # 不綁 in_port：只比對 nw_src，不論攻擊從哪個介面進入 s1 都擋得掉。
    base = f"table=0,priority={PRIORITY},ct_state=-trk,ip,nw_src={src_ip},hard_timeout={BAN_TIMEOUT},actions=drop"
    if dst_port:
        base = (f"table=0,priority={PRIORITY},ct_state=-trk,ip,nw_proto=6,"
                f"nw_src={src_ip},tp_dst={dst_port},hard_timeout={BAN_TIMEOUT},actions=drop")
    try:
        subprocess.run(["sudo", "ovs-ofctl", "-O", "OpenFlow13", "add-flow", BRIDGE, base], check=True)
        print(f"[REFRESHED/BLOCKED] drop rule for {src_ip} (timeout {BAN_TIMEOUT}s)", flush=True)
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] add-flow failed: {e}", flush=True)


def packet_callback(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP) and packet.haslayer(Raw)):
        return
    if packet[TCP].dport != HTTP_PORT:
        return
    src_ip = packet[IP].src
    payload = bytes(packet[Raw].load)
    payload_l = payload.lower()
    for kw in SQLI_KEYWORDS:
        if kw in payload or kw.lower() in payload_l:
            snippet = payload.decode("utf-8", errors="ignore")[:50]
            print(f"\n[DETECTED] SQLi signature from {src_ip} | keyword={kw!r} | {snippet}...", flush=True)
            if AUTO_BLOCK:                     # 高危政策：自動封鎖
                block_attacker(src_ip)
            if src_ip not in _ALERTED:        # 每來源只發一次告警事件
                emit_event(src_ip, packet[TCP].dport, auto_blocked=AUTO_BLOCK)
                _ALERTED.add(src_ip)
            return
    first_line = payload.decode("utf-8", errors="ignore").split("\r\n")[0]
    if first_line:
        print(f"[INFO] Normal traffic from {src_ip}: {first_line[:80]}", flush=True)


def main():
    if os.geteuid() != 0:
        print("Error: must run as root (scapy).", file=sys.stderr)
        sys.exit(1)
    print(f"SQLi IPS started | iface={SNIFF_IFACE} bridge={BRIDGE} port={HTTP_PORT} keywords={len(SQLI_KEYWORDS)}", flush=True)
    sniff(iface=SNIFF_IFACE, filter=f"tcp port {HTTP_PORT}", prn=packet_callback, store=0)


if __name__ == "__main__":
    main()
