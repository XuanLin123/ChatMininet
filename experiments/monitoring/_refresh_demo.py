#!/usr/bin/env python3
# 短版攻擊 burst（約 30s）：刷新事件與 Faucet 面板尖峰，供最終截圖。
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # experiments/
import lib_exp as L

L.stop_all_detectors()
time.sleep(1)
L.start_detector("guard")
L.start_detector("anomaly")
time.sleep(4)
print("baseline 6s", flush=True)
time.sleep(6)
print("attack 25s (SYN+ICMP flood)", flush=True)
L.mx("h1", "timeout 25 hping3 -S -p 8080 --flood 192.168.20.100", bg=True)
L.mx("h1", "timeout 25 hping3 --icmp --flood 192.168.20.100", bg=True)
time.sleep(27)
L.sh("mx h1 pkill -9 hping3 2>/dev/null")
print("recover 6s", flush=True)
time.sleep(6)
L.stop_detector("guard")
L.stop_detector("anomaly")
print("done", flush=True)
