#!/usr/bin/env python3
"""arp_watch.py - ARP spoofing 偵測（L2，展示 SDN 可做 IP-MAC 綁定防禦）。

以 scapy 監看 ARP，維護 IP→MAC 綁定表；當同一 IP 被不同 MAC 宣告（典型的
gateway 冒充 / 中間人）即判為 ARP spoofing，寫事件到 event_queue.jsonl。
因為是 L2 攻擊，封鎖要用「MAC」而非 IP（ban_handler.sh mac 模式 / ban_mac 工具）。

需 root（scapy）。Env: ARP_IFACE (預設 s1-eth2，h1/h2 所在側), EVENT_FILE
"""
import json
import os
import sys
import time
from pathlib import Path

try:
    from scapy.layers.l2 import ARP
    from scapy.sendrecv import sniff
except ImportError:
    from scapy.all import sniff, ARP  # noqa

IFACE      = os.getenv("ARP_IFACE", "s1-eth2")
EVENT_FILE = Path(os.getenv("EVENT_FILE", Path(__file__).resolve().parents[1] / "logs" / "event_queue.jsonl"))

bindings = {}      # ip -> mac（第一次看到的視為正當）
alerted  = set()   # (ip, mac) 已報過


def emit(ip, mac, old_mac):
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attack_type": "arp_spoof",
          "src": ip, "mac": mac, "conflict_with": old_mac, "iface": IFACE,
          "auto_blocked": False, "action": "ban_pending"}
    try:
        EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(EVENT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")
    except Exception as e:
        print(f"[WARN] emit failed: {e}", flush=True)


def handle(pkt):
    if not pkt.haslayer(ARP):
        return
    arp = pkt[ARP]
    if arp.op not in (1, 2):          # request / reply
        return
    ip, mac = arp.psrc, arp.hwsrc
    if not ip or ip == "0.0.0.0" or not mac:
        return
    old = bindings.get(ip)
    if old is None:
        bindings[ip] = mac
        print(f"[INFO] learn {ip} → {mac}", flush=True)
    elif old != mac and (ip, mac) not in alerted:
        print(f"[ALERT] arp_spoof: {ip} now claims {mac} (was {old})", flush=True)
        emit(ip, mac, old)
        alerted.add((ip, mac))


def main():
    if os.geteuid() != 0:
        print("Error: must run as root (scapy).", file=sys.stderr); sys.exit(1)
    print(f"[arp_watch] iface={IFACE}", flush=True)
    sniff(iface=IFACE, filter="arp", prn=handle, store=0)


if __name__ == "__main__":
    main()
