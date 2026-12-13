#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_headless.py - 以 headless(無 GUI、無 CLI)方式啟動 ChatMininet 模擬環境並常駐，
供自動化實驗使用。忠實複刻 AI_MininetRest.StartUp(visualize_enable=False) 的四個步驟
(ContainerNet.start → 卸除 L2 預設控制器 → 設定路由 → 啟動 REST 執行緒)，但以
signal.pause() 取代原本阻塞的 Mininet CLI，收到 SIGTERM/SIGINT 才呼叫 ShutDown() 收尾。

用法(需 root，且於專案根目錄執行，使 topo.json 相對路徑可解析)：
  sudo ~/Desktop/myenv/bin/python3 experiments/run_headless.py
就緒後會印出 [READY]；收到 SIGTERM 會收尾並印出 [SHUTDOWN_DONE]。
"""
import os
import signal
import sys
import traceback

# 於專案根目錄執行（topo.json 等為相對路徑）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

from Network.AIRestAPI import AI_MininetRest

_net = None


def _shutdown(*_):
    global _net
    print("[SHUTDOWN] 收到結束訊號，開始收尾…", flush=True)
    try:
        if _net is not None:
            _net.ShutDown()
    except Exception as e:
        print(f"[SHUTDOWN][WARN] {e}", flush=True)
    print("[SHUTDOWN_DONE]", flush=True)
    os._exit(0)


def main():
    global _net
    print("[BUILD] 建立 Containernet 拓樸並啟動 Faucet 容器…", flush=True)
    _net = AI_MininetRest(aws_binding=False)  # __init__ 內會 BuildContainernet + 啟動 Faucet

    # 複刻 StartUp(visualize_enable=False, term_enable=False, aws=False) 的非阻塞步驟
    print("[START] ContainerNet.start()", flush=True)
    _net.ContainerNet.start()
    print("[START] 卸除 L2 交換機的預設控制器", flush=True)
    _net._detach_l2_switches_from_controller()
    print("[START] 設定路由器靜態路由", flush=True)
    _net._configure_routers()
    print("[START] 啟動 REST API 執行緒", flush=True)
    _net.ThreadofRestAPI.start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print("[READY] 環境就緒並常駐。送 SIGTERM 可收尾。", flush=True)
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
