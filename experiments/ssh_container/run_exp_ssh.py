#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_exp_ssh.py - SSH 爆破(容器目標)量測驅動。

前置：先以 experiments/ssh_container/run_headless_ssh.py 起好環境(含 Docker 容器
sshtgt，sshd 監聽 2022、rsyslog 寫 /var/log/auth.log)。本程式：

  情境 internal  : 由 h1(192.168.10.10) 經模擬網路、通過 s1，對容器 sshd 反覆錯誤登入。
  情境 external  : 由 client_ext(10.0.20.10) 經 r1→Border→s1 發動。
  情境 normal    : 少量失敗 + 一次成功登入(對照，驗證不誤報)。

每次試驗：重啟偵測器 ssh_log_watch(狀態重設)、清容器 auth.log，發動後：
  - 從容器認證紀錄取第 1 次 / 第 5 次失敗的時間(RFC3339 微秒，直接解析)
  - 偵測事件寫入事件佇列的時刻:攻擊「之前」就啟動背景執行緒每 50ms 輪詢事件檔,
    取事件檔 st_mtime(ns 解析 = 偵測器實際寫檔時刻)。偵測延遲 = 寫檔時刻 − 第 5 次失敗時刻,
    不受「送完幾次登入才撈事件」影響(舊版阻塞式撈法會把 ~3 秒盲等窗算進去,已修正)。
  - 事件的 src / fails 欄位，src==攻擊節點 IP 才算指認正確
  - (攻擊情境) 偵測到即呼叫 scripts/ban_handler.sh 封鎖來源 IP，記錄 s1 流表
    出現 drop 規則的時間；封鎖後再連一次確認擋掉；試驗後清除規則。

輸出：raw/ssh_trials.csv、raw/events_ssh.jsonl、raw/authlog_excerpt.txt、
      raw/detector_sshlog.log、summary.json(各情境彙總)。

用法(root，專案根目錄)：
  sudo -E ~/Desktop/myenv/bin/python3 experiments/ssh_container/run_exp_ssh.py \
       [--internal 10] [--external 5] [--normal 10] [--no-block]
"""
import argparse
import datetime as dt
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)

NODE_NAME   = "sshtgt"
TARGET_IP   = "192.168.20.50"
SSHD_PORT   = 2022
AUTH_LOG    = "/var/log/auth.log"
BAN_HANDLER = str(ROOT / "scripts" / "ban_handler.sh")
DETECTOR    = str(ROOT / "scripts" / "monitor" / "ssh_log_watch.py")
PY          = os.environ.get("EXP_PY", sys.executable)   # 預設用當前直譯器,可用 EXP_PY 覆寫

OUTDIR = ROOT / "experiments" / "ssh_container" / "raw"
OUTDIR.mkdir(parents=True, exist_ok=True)
EVENT_FILE = OUTDIR / "event_queue_ssh.jsonl"      # 事件佇列(本實驗專用，格式同系統 event_queue.jsonl)
CSV_FILE   = OUTDIR / "ssh_trials.csv"
EVENTS_OUT = OUTDIR / "events_ssh.jsonl"
AUTH_OUT   = OUTDIR / "authlog_excerpt.txt"
DET_LOG    = OUTDIR / "detector_sshlog.log"

FAIL_RE = re.compile(r"Failed password for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})")
TS_RE   = re.compile(r"^(\S+?)\s+\S+\s+sshd")   # RFC3339 ts 在行首

SSH_OPTS = ["-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=6",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1", "-p", str(SSHD_PORT)]


def dexec(*args, timeout=15):
    return subprocess.run(["docker", "exec", f"mn.{NODE_NAME}", *args],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout)


def mx(node, *args, timeout=20):
    return subprocess.run(["mx", node, *args],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout)


def ssh_try(node, user, passwd, remote_cmd="true"):
    """由 node 以 sshpass 嘗試登入容器；回傳 (returncode, tail_output)。"""
    r = mx(node, "sshpass", "-p", passwd, "ssh", *SSH_OPTS,
           f"{user}@{TARGET_IP}", remote_cmd)
    out = (r.stdout or "").strip().splitlines()
    return r.returncode, (out[-1] if out else "")


def clear_auth_log():
    dexec("sh", "-c", f": > {AUTH_LOG}")


def read_auth_fail_times():
    """回傳容器 auth.log 內各 Failed password 的 (epoch, src) 清單，依序。"""
    r = dexec("cat", AUTH_LOG)
    rows = []
    for line in r.stdout.splitlines():
        m = FAIL_RE.search(line)
        if not m:
            continue
        mt = TS_RE.match(line)
        epoch = None
        if mt:
            try:
                epoch = dt.datetime.fromisoformat(mt.group(1)).timestamp()
            except ValueError:
                epoch = None
        rows.append((epoch, m.group(1)))
    return rows


# ---- 偵測器 ----
_detector_proc = None


def start_detector():
    global _detector_proc
    stop_detector()
    env = dict(os.environ)
    env.update({"SSHLOG_NODE": NODE_NAME, "SSHLOG_FILE": AUTH_LOG,
                "EVENT_FILE": str(EVENT_FILE)})
    # 以本程式為父行程直接管理(非 setsid)，試驗間精確 terminate；不是 scapy，無 SIGHUP 問題。
    f = open(DET_LOG, "a")
    f.write(f"\n==== detector start {dt.datetime.now().isoformat()} ====\n"); f.flush()
    _detector_proc = subprocess.Popen([PY, DETECTOR], env=env, stdout=f, stderr=subprocess.STDOUT)
    time.sleep(2.5)   # 等 tail -F 接上


def stop_detector():
    global _detector_proc
    if _detector_proc is not None:
        # 偵測器阻塞在讀 tail pipe，SIGTERM 要等下一行才生效 → 直接 SIGKILL 立即收掉，
        # 否則舊偵測器會殘留、與新偵測器同時寫事件(重複/串擾)。
        try:
            _detector_proc.kill(); _detector_proc.wait(timeout=5)
        except Exception:
            pass
        _detector_proc = None
    # 容器有自己的 PID namespace，宿主機看不到容器內 tail → 進容器精確名稱比對收掉孤兒 tail
    subprocess.run(["docker", "exec", f"mn.{NODE_NAME}", "pkill", "-x", "tail"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)


def event_count():
    try:
        return sum(1 for _ in open(EVENT_FILE))
    except FileNotFoundError:
        return 0


def wait_for_event(baseline, attacker_ip, max_wait=20.0):
    """輪詢事件佇列，等出現新的 ssh_brute 事件。回傳 (arrival_epoch, event_dict) 或 (None, None)。
    (normal 情境用:只需知道時間窗內是否誤報,不需毫秒級寫檔時刻。)"""
    deadline = time.time() + max_wait
    while time.time() < deadline:
        if event_count() > baseline:
            lines = open(EVENT_FILE).read().splitlines()
            for ln in lines[baseline:]:
                try:
                    ev = json.loads(ln)
                except Exception:
                    continue
                if ev.get("attack_type") == "ssh_brute":
                    return time.time(), ev
        time.sleep(0.1)
    return None, None


def _new_brute(baseline_lines):
    """回傳 baseline 之後第一筆 ssh_brute 事件 dict，沒有則 None。"""
    try:
        lines = open(EVENT_FILE).read().splitlines()
    except FileNotFoundError:
        return None
    for ln in lines[baseline_lines:]:
        try:
            ev = json.loads(ln)
        except Exception:
            continue
        if ev.get("attack_type") == "ssh_brute":
            return ev
    return None


class EventPoller(threading.Thread):
    """攻擊「之前」就啟動;每 50ms 輪詢事件檔,第一次看到新 ssh_brute 事件即記錄
    (a) 執行緒看到的 wall-clock、(b) 事件檔 st_mtime(ns 解析 = 偵測器實際寫檔時刻)。
    如此偵測延遲不受「送完幾次登入才撈事件」影響,量到的是真實寫檔時刻。"""
    def __init__(self, baseline_lines):
        super().__init__(daemon=True)
        self.baseline = baseline_lines
        self._stopev = threading.Event()   # 勿用 _stop:會蓋掉 Thread 內部 _stop() 方法
        self.seen_wall = None
        self.seen_mtime = None
        self.event = None

    def run(self):
        while not self._stopev.is_set():
            ev = _new_brute(self.baseline)
            if ev is not None:
                self.seen_wall = time.time()
                try:
                    self.seen_mtime = os.stat(EVENT_FILE).st_mtime_ns / 1e9
                except OSError:
                    self.seen_mtime = self.seen_wall
                self.event = ev
                return
            self._stopev.wait(0.05)

    def stop(self):
        self._stopev.set()


# ---- 封鎖 ----
def flow_has_ban(src):
    r = subprocess.run(["sudo", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return f"nw_src={src}" in r.stdout and "drop" in r.stdout


def ban_and_time(src):
    """呼叫 ban_handler 封鎖 src(全部流量)，輪詢 s1 流表出現 drop 規則的時刻。"""
    t0 = time.time()
    subprocess.run(["sudo", "bash", BAN_HANDLER, src],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 5
    while time.time() < deadline:
        if flow_has_ban(src):
            return t0, time.time()
        time.sleep(0.02)
    return t0, None


def clear_ban(src):
    subprocess.run(["sudo", "ovs-ofctl", "-O", "OpenFlow13", "del-flows", "s1",
                    f"ip,nw_src={src}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)


# ---- 試驗 ----
def append_authlog_excerpt(tag):
    with open(AUTH_OUT, "a") as f:
        f.write(f"\n===== {tag} =====\n")
        r = dexec("cat", AUTH_LOG)
        for line in r.stdout.splitlines():
            if "Failed password" in line or "Accepted password" in line:
                f.write(line + "\n")


def run_attack_trial(trial, scenario, node, node_ip, n_fail, do_block):
    clear_ban(node_ip)          # 清掉上一輪可能殘留的封鎖規則，確保本輪攻擊能進來
    clear_auth_log()
    start_detector()
    baseline = event_count()
    poller = EventPoller(baseline)
    poller.start()              # 攻擊「之前」就開始背景輪詢,避免量到盲等窗
    print(f"  [{scenario} #{trial}] {n_fail} 次錯誤登入 from {node}({node_ip})", flush=True)
    for i in range(n_fail):
        ssh_try(node, "baduser", f"wrong_{i}")
        if i < n_fail - 1:
            time.sleep(3)    # ~每 3 秒一次(與上一輪相近)

    # 等背景執行緒抓到事件(多數情況在送登入期間就抓到了)
    deadline = time.time() + 20
    while poller.is_alive() and time.time() < deadline:
        time.sleep(0.02)
    poller.stop(); poller.join(timeout=2)

    append_authlog_excerpt(f"{scenario} trial {trial}")
    fails_rows = read_auth_fail_times()
    t1 = fails_rows[0][0] if len(fails_rows) >= 1 else None
    t5 = fails_rows[4][0] if len(fails_rows) >= 5 else None

    ev = poller.event
    # 事件實際寫檔時刻(ns 解析);取不到 mtime 時退回執行緒看到的時刻
    ev_epoch = poller.seen_mtime if poller.seen_mtime else poller.seen_wall
    detected = ev is not None
    ev_src   = ev.get("src") if ev else ""
    ev_fails = ev.get("fails") if ev else ""
    src_ok   = (ev_src == node_ip)
    det_lat  = (ev_epoch - t5) if (detected and t5 and ev_epoch) else None

    ban_t0 = rule_t = block_lat = None
    post_block = ""
    if detected and do_block:
        ban_t0, rule_t = ban_and_time(ev_src)
        if rule_t and ban_t0:
            block_lat = rule_t - ban_t0      # 純 SDN 流表安裝延遲(自呼叫 ban_handler 起算)
        rc, _ = ssh_try(node, "baduser", "wrong_post")
        post_block = "blocked" if rc != 0 else "still_up"
        if ev:
            with open(EVENTS_OUT, "a") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        clear_ban(ev_src)
    elif detected and ev:
        with open(EVENTS_OUT, "a") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")

    stop_detector()
    row = {
        "trial": trial, "scenario": scenario, "attacker": node, "attacker_ip": node_ip,
        "n_fail_sent": n_fail,
        "t_fail1": f"{t1:.3f}" if t1 else "", "t_fail5": f"{t5:.3f}" if t5 else "",
        "t_event": f"{ev_epoch:.3f}" if ev_epoch else "",         # = 事件檔寫檔時刻(mtime)
        "poll_seen_wall": f"{poller.seen_wall:.3f}" if poller.seen_wall else "",
        "detected": int(detected), "event_src": ev_src, "event_fails": ev_fails,
        "src_correct": int(src_ok),
        "detect_latency_s": f"{det_lat:.3f}" if det_lat is not None else "",
        "t_rule": f"{rule_t:.3f}" if rule_t else "",
        "block_latency_s": f"{block_lat:.3f}" if block_lat is not None else "",
        "post_block": post_block,
    }
    print(f"      detected={detected} src={ev_src} fails={ev_fails} "
          f"lat={row['detect_latency_s']} block_lat={row['block_latency_s']} post={post_block}", flush=True)
    return row


def run_normal_trial(trial, node, node_ip, n_fail):
    clear_auth_log()
    start_detector()
    baseline = event_count()
    print(f"  [normal #{trial}] {n_fail} 次錯誤 + 1 次成功 from {node}", flush=True)
    for i in range(n_fail):
        ssh_try(node, "baduser", f"wrong_{i}")
        time.sleep(3)
    rc, _ = ssh_try(node, "testuser", "goodpass", "echo OK")
    # 正常情境等一個時間窗確認不誤報
    arr_epoch, ev = wait_for_event(baseline, node_ip, max_wait=8)
    append_authlog_excerpt(f"normal trial {trial}")
    stop_detector()
    fp = ev is not None
    row = {
        "trial": trial, "scenario": "normal", "attacker": node, "attacker_ip": node_ip,
        "n_fail_sent": n_fail, "t_fail1": "", "t_fail5": "", "t_event": "",
        "detected": int(fp), "event_src": ev.get("src") if ev else "",
        "event_fails": ev.get("fails") if ev else "", "src_correct": "",
        "detect_latency_s": "", "t_rule": "", "block_latency_s": "",
        "post_block": "login_ok" if rc == 0 else "login_fail",
    }
    print(f"      false_positive={fp} control_login={'ok' if rc==0 else 'fail'}", flush=True)
    return row


def summarize(rows, scenario):
    s = [r for r in rows if r["scenario"] == scenario]
    if not s:
        return None
    n = len(s)
    det = sum(r["detected"] for r in s)
    if scenario == "normal":
        return {"scenario": scenario, "trials": n, "detections": det,
                "false_positive_rate": round(det / n, 3)}
    src_ok = sum(1 for r in s if r.get("src_correct") == 1)
    lats = [float(r["detect_latency_s"]) for r in s if r["detect_latency_s"]]
    blats = [float(r["block_latency_s"]) for r in s if r["block_latency_s"]]
    out = {"scenario": scenario, "trials": n, "detections": det,
           "src_correct": src_ok, "detection_rate": round(det / n, 3),
           "false_positive_rate": 0.0}
    if lats:
        out["detect_latency_mean_s"] = round(statistics.mean(lats), 3)
        out["detect_latency_std_s"]  = round(statistics.pstdev(lats), 3) if len(lats) > 1 else 0.0
    if blats:
        out["block_latency_mean_s"] = round(statistics.mean(blats), 3)
        out["block_latency_std_s"]  = round(statistics.pstdev(blats), 3) if len(blats) > 1 else 0.0
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--internal", type=int, default=10)
    ap.add_argument("--external", type=int, default=5)
    ap.add_argument("--normal",   type=int, default=10)
    ap.add_argument("--nfail",    type=int, default=6, help="每次攻擊試驗發幾次錯誤登入(>=5)")
    ap.add_argument("--normal-nfail", type=int, default=2)
    ap.add_argument("--no-block", action="store_true")
    args = ap.parse_args()
    do_block = not args.no_block

    # 清空本實驗專用輸出
    for p in (EVENT_FILE, EVENTS_OUT, AUTH_OUT):
        try: p.unlink()
        except FileNotFoundError: pass

    rows = []
    # 連線暖身(讓 Faucet 學到 inter-VLAN 路徑，避免首次 ARP 逾時)
    print("[warmup] h1/client_ext -> sshtgt", flush=True)
    mx("h1", "ping", "-c3", "-W2", TARGET_IP)
    mx("client_ext", "ping", "-c3", "-W2", TARGET_IP)

    print(f"=== 內部攻擊 x{args.internal} ===", flush=True)
    for t in range(1, args.internal + 1):
        rows.append(run_attack_trial(t, "internal", "h1", "192.168.10.10", args.nfail, do_block))

    if args.external > 0:
        print(f"=== 外部攻擊 x{args.external} ===", flush=True)
        for t in range(1, args.external + 1):
            rows.append(run_attack_trial(t, "external", "client_ext", "10.0.20.10", args.nfail, do_block))

    print(f"=== 正常對照 x{args.normal} ===", flush=True)
    for t in range(1, args.normal + 1):
        rows.append(run_normal_trial(t, "h1", "192.168.10.10", args.normal_nfail))

    # 寫 CSV
    cols = ["trial", "scenario", "attacker", "attacker_ip", "n_fail_sent",
            "t_fail1", "t_fail5", "t_event", "poll_seen_wall", "detected", "event_src",
            "event_fails", "src_correct", "detect_latency_s", "t_rule", "block_latency_s",
            "post_block"]
    with open(CSV_FILE, "w") as f:
        f.write(",".join(cols) + "\n")
        for r in rows:
            f.write(",".join(str(r.get(c, "")) for c in cols) + "\n")

    summary = {k: v for k, v in
               ((sc, summarize(rows, sc)) for sc in ("internal", "external", "normal")) if v}
    (OUTDIR / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\n=== SUMMARY ===", flush=True)
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    print(f"\nCSV: {CSV_FILE}\nEvents: {EVENTS_OUT}\nAuthlog: {AUTH_OUT}", flush=True)


if __name__ == "__main__":
    try:
        main()
    finally:
        stop_detector()
