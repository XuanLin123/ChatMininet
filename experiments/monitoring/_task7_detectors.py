#!/usr/bin/env python3
# 啟動全部 5 個偵測器並製造各類攻擊事件；偵測器留在執行中（供截圖時全綠）。
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # experiments/
import lib_exp as L

TARGET = "192.168.20.100"
GW = "192.168.10.1"

print("stop old detectors", flush=True)
L.stop_all_detectors(); time.sleep(1)
L.clear_drop_flows()

for d in ["guard", "anomaly", "sqli", "arp", "sshlog"]:
    L.start_detector(d)
    print("started", d, flush=True)
time.sleep(5)

print("baseline 5s", flush=True)
time.sleep(5)

print("attacks: SYN+ICMP 限速 500pps 12s（遠超門檻但不壓垮 scapy 偵測器）, sqli, arp_spoof, ssh fails", flush=True)
# -i u2000 ≈ 500 pps（門檻 SYN=30、ICMP=50），足以觸發且不會淹死 scapy
L.mx("h1", f"timeout 12 hping3 -S -p 8080 -i u2000 {TARGET}", bg=True)
L.mx("h1", f"timeout 12 hping3 --icmp -i u2000 {TARGET}", bg=True)
# sqli（URL 編碼 GET 注入）
L.mx("h1", f"curl -s -m3 -o /dev/null 'http://{TARGET}:80/login.php?username=%27%20OR%20%271%27%3D%271&password=x'")
# arp spoof（冒充閘道）
L.mx("h1", f"{L.PY} {L.ROOT}/scripts/attack/arp_spoof.py 192.168.10.11 {GW} 8")
# ssh 失敗登入（真實連線嘗試，產生 Failed password 讓 ssh_log 偵測；對 h2 的 22）
L.mx("h1", "for i in 1 2 3 4 5 6; do timeout 3 sshpass -p wrong ssh -o StrictHostKeyChecking=no "
            "-o ConnectTimeout=2 root@192.168.10.11 true 2>/dev/null; done", bg=True)
time.sleep(14)
L.sh("mx h1 pkill -9 hping3 2>/dev/null")

print("偵測器存活檢查:", flush=True)
import os
alive = {}
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        c = open(f"/proc/{pid}/cmdline","rb").read().replace(b"\x00",b" ").decode("utf-8","replace")
    except Exception:
        continue
    for name,pat in {"guard":"s1_guard_watch.sh","anomaly":"anomaly_watch.py","sqli":"sql_def.py",
                     "ssh_log":"ssh_log_watch.py","arp":"arp_watch.py"}.items():
        if pat in c: alive[name]=1
print("  alive:", sorted(alive.keys()), flush=True)
print("DONE (detectors left running)", flush=True)
