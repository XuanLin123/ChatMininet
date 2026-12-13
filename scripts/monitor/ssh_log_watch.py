#!/usr/bin/env python3
"""ssh_log_watch.py - 真·SSH 爆破偵測（主機側，讀 sshd 認證 log 數登入失敗）。

網路側 s1_guard_watch 只看得到「連線速率」，看不到「密碼試了幾次、是否失敗」。
本偵測器 tail 目標的 sshd auth log，數每來源的「Failed password」次數，
超過門檻即寫事件（attack_type=ssh_brute，附真實失敗次數）到 event_queue.jsonl。

⚠️ Mininet addHost 與宿主機共用檔案系統 → plain host 的 /var/log/auth.log 是宿主機全機的。
   因此目標建議用 Docker 節點 (Containernet)，其 auth.log 隔離：設 SSHLOG_NODE 以
   `docker exec mn.<node> tail -F <path>` 讀取。或用 SSHLOG_FILE 指定明確檔案。

Env: SSHLOG_NODE (docker 節點名，優先) | SSHLOG_FILE (預設 /var/log/auth.log)
     SSH_FAIL_THRESH (預設 5), SSH_FAIL_WINDOW (秒, 預設 30), EVENT_FILE
"""
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections import deque
from pathlib import Path

NODE        = os.getenv("SSHLOG_NODE", "")
LOGFILE     = os.getenv("SSHLOG_FILE", "/var/log/auth.log")
FAIL_THRESH = int(os.getenv("SSH_FAIL_THRESH", "5"))
FAIL_WINDOW = int(os.getenv("SSH_FAIL_WINDOW", "30"))
EVENT_FILE  = Path(os.getenv("EVENT_FILE", Path(__file__).resolve().parents[1] / "logs" / "event_queue.jsonl"))
COOLDOWN    = 20

FAIL_RE = re.compile(r"Failed password for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})")


def emit(src, fails):
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attack_type": "ssh_brute",
          "src": src, "port": 22, "fails": fails, "window_s": FAIL_WINDOW, "threshold": FAIL_THRESH,
          "auto_blocked": False, "action": "ban_pending"}
    try:
        EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(EVENT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")
    except Exception as e:
        print(f"[WARN] emit failed: {e}", flush=True)


def tail_cmd():
    if NODE:
        return ["docker", "exec", f"mn.{NODE}", "tail", "-n", "0", "-F", LOGFILE]
    return ["sudo", "tail", "-n", "0", "-F", LOGFILE]


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    src = f"node mn.{NODE}:{LOGFILE}" if NODE else LOGFILE
    print(f"[ssh_log_watch] tailing {src}  (>{FAIL_THRESH} fails / {FAIL_WINDOW}s)", flush=True)
    proc = subprocess.Popen(tail_cmd(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    hist = {}        # ip -> deque[timestamps]
    last_emit = {}
    for line in proc.stdout:
        m = FAIL_RE.search(line)
        if not m:
            continue
        ip = m.group(1); now = time.time()
        dq = hist.setdefault(ip, deque())
        dq.append(now)
        while dq and now - dq[0] > FAIL_WINDOW:
            dq.popleft()
        if len(dq) >= FAIL_THRESH and now - last_emit.get(ip, 0) > COOLDOWN:
            print(f"[ALERT] ssh_brute {ip} {len(dq)} fails/{FAIL_WINDOW}s", flush=True)
            emit(ip, len(dq))
            last_emit[ip] = now


if __name__ == "__main__":
    main()
