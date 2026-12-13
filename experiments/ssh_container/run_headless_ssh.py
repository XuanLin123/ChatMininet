#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_headless_ssh.py - 與 experiments/run_headless.py 相同的 headless 常駐啟動，
但改用含「Docker SSH 目標容器 sshtgt」的拓樸 experiments/ssh_container/topo_ssh.json
(= Platform-Data/topo.json 外加一台 Containernet Docker 節點 sshtgt)。

啟動後額外做兩件 topo.json 版沒有的事(Docker 節點不會自動設定)：
  1. 幫 sshtgt 設 default route via 192.168.20.1 (Faucet VIP)，使回程可達內/外部攻擊者。
  2. 在 sshtgt 內啟動 sshd，並以 `sshd -E /var/log/auth.log` 把認證紀錄寫到明確檔案
     (容器內無 syslog)。偵測器以 SSHLOG_NODE=sshtgt 讀 docker exec 的 /var/log/auth.log。

用法(需 root，專案根目錄執行)：
  sudo ~/Desktop/myenv/bin/python3 experiments/ssh_container/run_headless_ssh.py
就緒印出 [READY_SSH]；SIGTERM 收尾印 [SHUTDOWN_DONE]。
"""
import os
import signal
import subprocess
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

from Network.AIRestAPI import AI_MininetRest

TOPO = os.path.join("experiments", "ssh_container", "topo_ssh.json")
GW = "192.168.20.1"          # Faucet VIP for 192.168.20.0/24
AUTH_LOG = "/var/log/auth.log"
# 容器 sshd 監聽埠。注意：本單機實驗 VM 的宿主機自身在 0.0.0.0:22 跑 sshd，
# 會與「容器目標的 22 埠」在模擬網路路徑上衝突(實測只有 22 埠會被攔截、
# 其餘埠正常)。為不停掉宿主機 sshd(避免把使用者踢出 VM)，容器 sshd 改用 2022。
# 偵測器只讀 auth.log 的失敗紀錄，與埠號無關；攻擊一律打 2022。
SSHD_PORT = 2022
_net = None


def _shutdown(*_):
    global _net
    print("[SHUTDOWN] 收到結束訊號，開始收尾…", flush=True)
    try:
        if _net is not None:
            _net.ShutDown()
    except Exception as e:
        print(f"[SHUTDOWN][WARN] {e}", flush=True)
    # 保險：移除殘留容器
    subprocess.run(["docker", "rm", "-f", "mn.sshtgt"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("[SHUTDOWN_DONE]", flush=True)
    os._exit(0)


def _dexec(*args):
    return subprocess.run(["docker", "exec", "mn.sshtgt", *args],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def _setup_sshtgt():
    # 等容器就緒
    for _ in range(30):
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "mn.sshtgt"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        if r.stdout.strip() == "true":
            break
        time.sleep(0.5)
    # Containernet 的 Docker 節點介面可能是 DOWN 且沒有預設路由 → 手動補上
    _dexec("ip", "link", "set", "sshtgt-eth0", "up")
    _dexec("ip", "route", "replace", "default", "via", GW, "dev", "sshtgt-eth0")
    # 啟動 rsyslog(容器內無 syslog)→ sshd 的認證訊息才會帶時間戳寫入 /var/log/auth.log
    _dexec("sh", "-c", f": > {AUTH_LOG}")
    _dexec("mkdir", "-p", "/run/sshd")
    _dexec("pkill", "-x", "rsyslogd")
    _dexec("pkill", "-x", "sshd")
    time.sleep(0.5)
    _dexec("sh", "-c", "rsyslogd 2>/dev/null; true")
    time.sleep(0.5)
    # 走 syslog → rsyslog → auth.log(帶 RFC3339 微秒時間戳)；用 2022 埠避開宿主機 :22
    r = _dexec("/usr/sbin/sshd", "-p", str(SSHD_PORT))
    print(f"[SSHTGT] sshd(:{SSHD_PORT}) start rc=({r.stdout.strip() or 'ok'})", flush=True)
    r = _dexec("sh", "-c", "pgrep -x sshd | head -1")
    print(f"[SSHTGT] sshd pid={r.stdout.strip() or 'NONE'}", flush=True)
    r = _dexec("sh", "-c", "pgrep -x rsyslogd | head -1")
    print(f"[SSHTGT] rsyslogd pid={r.stdout.strip() or 'NONE'}", flush=True)
    # 讓容器對閘道送流量，使 Faucet 先學到此節點(避免首次 inter-VLAN ARP 逾時)
    _dexec("sh", "-c", f"ping -c2 -W2 {GW} >/dev/null 2>&1; true")


def main():
    global _net
    print("[BUILD] 建立含 SSH 目標容器的 Containernet 拓樸並啟動 Faucet 容器…", flush=True)
    _net = AI_MininetRest(aws_binding=False, topo_jsonpath=TOPO)

    print("[START] ContainerNet.start()", flush=True)
    _net.ContainerNet.start()
    print("[START] 卸除 L2 交換機的預設控制器", flush=True)
    _net._detach_l2_switches_from_controller()
    print("[START] 設定路由器靜態路由", flush=True)
    _net._configure_routers()
    print("[START] 設定 SSH 目標容器 (route + sshd)", flush=True)
    _setup_sshtgt()
    print("[START] 啟動 REST API 執行緒", flush=True)
    _net.ThreadofRestAPI.start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print("[READY_SSH] 環境就緒並常駐。送 SIGTERM 可收尾。", flush=True)
    while True:
        signal.pause()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FATAL] {e}", flush=True)
        traceback.print_exc()
        try:
            if _net is not None:
                _net.ShutDown()
        finally:
            os._exit(1)
