#!/usr/bin/env python3
"""
Monitor_server.py - MCP tools for attack detection on s1 and IP banning.

Tools (all return a JSON string):
 - start_detection(threshold) / stop_detection() / is_detection_running()
 - get_watch_status(lines) / get_logs(lines)
 - start_alert_service() / stop_alert_service() / alert_service_status()
 - ban_ip(ip, port)

Scripts live in ChatSDN/scripts/monitor/ (s1_guard_watch.sh, alert_worker.py);
logs in scripts/logs/, PID files in scripts/run/.
"""
import json
import re
import subprocess
import sys
import time

from mcp.server.fastmcp import FastMCP

from mcp_common import LOG_DIR, RUN_DIR, SCRIPTS_DIR, err, is_pid_alive, ok, pgrep, read_pid, remove_file, tail, terminate, valid_ipv4, write_pid

MONITOR_DIR   = SCRIPTS_DIR / "monitor"
WATCH_SCRIPT  = MONITOR_DIR / "s1_guard_watch.sh"   # SYN flood + SSH 爆破 (網路側連線速率)
ALERT_WORKER  = MONITOR_DIR / "alert_worker.py"     # 事件 → Telegram 告警
SQLI_IPS      = MONITOR_DIR / "sql_def.py"          # SQL injection DPI + 自動封鎖
LOGFILE       = LOG_DIR / "s1_guard_watch.log"
ALERT_LOGFILE = LOG_DIR / "alert_worker.log"
SQLI_LOGFILE  = LOG_DIR / "sql_def.log"
PIDFILE       = RUN_DIR / "s1_guard_watch.pid"
ALERT_PIDFILE = RUN_DIR / "alert_worker.pid"
SQLI_PIDFILE  = RUN_DIR / "sql_def.pid"
EVENT_FILE    = LOG_DIR / "event_queue.jsonl"
BAN_SCRIPT    = SCRIPTS_DIR / "ban_handler.sh"

mcp = FastMCP("adk_mcp_monitor", log_level="WARNING")  # INFO log 會洗版 agent 終端機


def _pids(pidfile, pattern) -> list:
    pids = {p for p in [read_pid(pidfile), *pgrep(pattern)] if is_pid_alive(p)}
    return sorted(pids)


def _stop(pidfile, pattern) -> list:
    killed = [p for p in _pids(pidfile, pattern) if terminate(p, wait_sec=5)]
    remove_file(pidfile)
    return killed


def _start_background(cmd, pidfile, logfile, banner) -> dict:
    with open(logfile, "a") as log:
        log.write(f"\n=== {banner} {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        log.flush()
        proc = subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                start_new_session=True, close_fds=True)
    time.sleep(1.0)
    if proc.poll() is not None:
        return {"ok": False, "error": f"process exited immediately (code {proc.returncode})",
                "log_tail": tail(logfile, 10)}
    write_pid(pidfile, proc.pid)
    return {"ok": True, "pid": proc.pid, "log": str(logfile)}


# -------------------- Detection (s1_guard_watch.sh) --------------------
def _detection_pids() -> list:
    return _pids(PIDFILE, str(WATCH_SCRIPT))


@mcp.tool("is_detection_running")
def is_detection_running() -> str:
    """Return whether the s1 attack detector (s1_guard_watch.sh) is running."""
    pids = _detection_pids()
    return ok(running=bool(pids), pids=pids)


@mcp.tool("start_detection")
def start_detection(threshold: int = 30, ssh_threshold: int = 10, ifaces: str = "s1-eth3") -> str:
    """Start the network-side connection-rate detector (s1_guard_watch.sh).

    Detects SYN flood (tcp/8080) and SSH brute-force (tcp/22) by per-source new-connection rate.
    - threshold:     SYN flood alerts above this many SYN/s per source (default 30)
    - ssh_threshold: SSH brute alerts above this many conn/s per source to port 22 (default 10)
    - ifaces:        space-separated interfaces to watch; default 's1-eth3' (victim/server side,
                     catches both external and internal attackers hitting s3-side services)
    """
    if not WATCH_SCRIPT.is_file():
        return err(f"watch script not found: {WATCH_SCRIPT}")
    if pids := _detection_pids():
        return ok(msg="already running", pids=pids, log=str(LOGFILE))
    env = ["env", f"THRESH={int(threshold)}", f"SSH_THRESH={int(ssh_threshold)}",
           f"MONITOR_IFACES={ifaces}"]
    r = _start_background(env + [str(WATCH_SCRIPT)], PIDFILE, LOGFILE,
                          f"start_detection THRESH={threshold} SSH_THRESH={ssh_threshold} IF={ifaces}")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_detection")
def stop_detection() -> str:
    """Stop the s1 attack detector (thoroughly: all guard instances + their root tcpdumps)."""
    killed = _stop(PIDFILE, str(WATCH_SCRIPT))
    # 徹底清除殘留：script 的 tcpdump 以 root 執行，user 的 os.kill 殺不到；
    # 另外掃掉任何孤兒 s1_guard_watch.sh 父程序，避免下次 start 誤判「已在執行」。
    subprocess.run(["sudo", "pkill", "-f", str(WATCH_SCRIPT)], stdin=subprocess.DEVNULL)
    subprocess.run(["sudo", "pkill", "-f", "tcpdump -nn -tt -U -i"], stdin=subprocess.DEVNULL)
    remove_file(PIDFILE)
    return ok(killed=killed, msg="stopped" if killed else "detector was not running")


@mcp.tool("get_watch_status")
def get_watch_status(lines: int = 20) -> str:
    """Return detector status, the latest detection events and the latest detector log lines."""
    events = []
    for ln in tail(EVENT_FILE, lines):
        try:
            events.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return ok(running=bool(_detection_pids()), events_tail=events,
              log_tail=tail(LOGFILE, 50), event_file=str(EVENT_FILE))


@mcp.tool("get_logs")
def get_logs(lines: int = 200) -> str:
    """Return the last N lines of the detector log and the alert worker log."""
    return ok(detector_log=tail(LOGFILE, lines), alert_worker_log=tail(ALERT_LOGFILE, lines))


# -------------------- Alert service (alert_worker.py) --------------------
def _alert_pids() -> list:
    return _pids(ALERT_PIDFILE, str(ALERT_WORKER))


@mcp.tool("start_alert_service")
def start_alert_service() -> str:
    """Start the alert worker (alert_worker.py) in the background."""
    if pids := _alert_pids():
        return ok(msg="alert service already running", pids=pids)
    if not ALERT_WORKER.is_file():
        return err(f"alert worker not found: {ALERT_WORKER}")
    r = _start_background([sys.executable, str(ALERT_WORKER)], ALERT_PIDFILE, ALERT_LOGFILE, "start_alert_service")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_alert_service")
def stop_alert_service() -> str:
    """Stop the alert worker."""
    killed = _stop(ALERT_PIDFILE, str(ALERT_WORKER))
    return ok(killed=killed, msg="stopped" if killed else "alert service was not running")


@mcp.tool("alert_service_status")
def alert_service_status() -> str:
    """Return whether the alert worker is running."""
    pids = _alert_pids()
    return ok(running=bool(pids), pids=pids)


# -------------------- SQL injection IPS (sql_def.py) --------------------
def _sqli_pids() -> list:
    return _pids(SQLI_PIDFILE, str(SQLI_IPS))


@mcp.tool("start_sqli_ips")
def start_sqli_ips(iface: str = "s1-eth3", http_port: int = 80) -> str:
    """Start the SQL-injection IPS (sql_def.py): scapy DPI on HTTP traffic; on a SQLi signature
    it auto-blocks the source on s1 and emits an event (attack_type=sqli) for Telegram alerting.
    - iface:     interface to sniff (default s1-eth3, victim/server side)
    - http_port: web server port to inspect (default 80)"""
    if pids := _sqli_pids():
        return ok(msg="sqli ips already running", pids=pids)
    if not SQLI_IPS.is_file():
        return err(f"sqli ips not found: {SQLI_IPS}")
    # scapy 需要 root；以 sudo 啟動（環境已設 NOPASSWD）。-E 保留環境變數。
    env = ["sudo", "-E", "env", f"SQLDEF_IFACE={iface}", f"SQLDEF_HTTP_PORT={int(http_port)}"]
    r = _start_background(env + [sys.executable, str(SQLI_IPS)], SQLI_PIDFILE, SQLI_LOGFILE,
                          f"start_sqli_ips iface={iface} port={http_port}")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_sqli_ips")
def stop_sqli_ips() -> str:
    """Stop the SQL-injection IPS."""
    running = bool(_sqli_pids())
    # 以 root 執行，一般使用者的 os.kill 殺不到 → 用 sudo pkill
    subprocess.run(["sudo", "pkill", "-f", str(SQLI_IPS)], stdin=subprocess.DEVNULL)
    remove_file(SQLI_PIDFILE)
    return ok(msg="stopped" if running else "sqli ips was not running")


@mcp.tool("sqli_ips_status")
def sqli_ips_status() -> str:
    """Return whether the SQL-injection IPS is running."""
    pids = _sqli_pids()
    return ok(running=bool(pids), pids=pids)


# -------------------- Ban --------------------
@mcp.tool("ban_ip")
def ban_ip(ip: str, port: int = 0) -> str:
    """Block traffic from a source IPv4 address on switch s1 (OpenFlow drop rule, default 60s).
    port: optional TCP destination port to block; 0 = block all IP traffic from that source."""
    ip = ip.strip()
    if not valid_ipv4(ip):
        return err(f"invalid IPv4 address: {ip!r}")
    if not BAN_SCRIPT.is_file():
        return err(f"ban script not found: {BAN_SCRIPT}")
    cmd = ["bash", str(BAN_SCRIPT), ip] + ([str(int(port))] if port else [])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return err("ban script timed out", ip=ip)
    out = (r.stdout + r.stderr).strip()
    if r.returncode != 0 or "❌" in out:
        return err("ban failed", ip=ip, output=out)
    return ok(ip=ip, port=port or None, output=out)


@mcp.tool("ban_mac")
def ban_mac(mac: str) -> str:
    """Block all traffic from a source MAC on switch s1 (for L2 attacks such as ARP spoofing)."""
    mac = mac.strip().lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        return err(f"invalid MAC: {mac!r}")
    if not BAN_SCRIPT.is_file():
        return err(f"ban script not found: {BAN_SCRIPT}")
    try:
        r = subprocess.run(["bash", str(BAN_SCRIPT), mac], capture_output=True, text=True,
                           timeout=20, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return err("ban script timed out", mac=mac)
    out = (r.stdout + r.stderr).strip()
    if r.returncode != 0 or "❌" in out:
        return err("ban failed", mac=mac, output=out)
    return ok(mac=mac, output=out)


# ==================== 其他攻擊偵測器 (anomaly / arp / ssh-brute) ====================
ANOMALY   = MONITOR_DIR / "anomaly_watch.py"     # ICMP/UDP flood + port scan
ARP_WATCH = MONITOR_DIR / "arp_watch.py"         # ARP spoofing (需 root)
SSH_WATCH = MONITOR_DIR / "ssh_log_watch.py"     # SSH 爆破 (讀 sshd log)
ANOMALY_PID, ARP_PID, SSH_PID = RUN_DIR / "anomaly.pid", RUN_DIR / "arp_watch.pid", RUN_DIR / "ssh_log.pid"
ANOMALY_LOG, ARP_LOG, SSH_LOG = LOG_DIR / "anomaly.log", LOG_DIR / "arp_watch.log", LOG_DIR / "ssh_log.log"


def _sudo_stop(pidfile, script):
    """停掉以 root 執行的偵測器（user os.kill 殺不到 → sudo pkill）。"""
    running = bool(_pids(pidfile, str(script)))
    subprocess.run(["sudo", "pkill", "-f", str(script)], stdin=subprocess.DEVNULL)
    remove_file(pidfile)
    return running


@mcp.tool("start_anomaly_detection")
def start_anomaly_detection(iface: str = "s1-eth3") -> str:
    """Start ICMP/UDP flood + port-scan detector (anomaly_watch.py) on the given interface."""
    if pids := _pids(ANOMALY_PID, str(ANOMALY)):
        return ok(msg="already running", pids=pids)
    if not ANOMALY.is_file():
        return err(f"not found: {ANOMALY}")
    r = _start_background(["env", f"ANOMALY_IFACE={iface}", sys.executable, str(ANOMALY)],
                          ANOMALY_PID, ANOMALY_LOG, f"start_anomaly iface={iface}")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_anomaly_detection")
def stop_anomaly_detection() -> str:
    """Stop the ICMP/UDP flood + port-scan detector."""
    running = _sudo_stop(ANOMALY_PID, ANOMALY)
    return ok(msg="stopped" if running else "anomaly detector was not running")


@mcp.tool("start_arp_detection")
def start_arp_detection(iface: str = "s1-eth2") -> str:
    """Start ARP-spoofing detector (arp_watch.py, needs root) on the given interface (default s1-eth2, host side)."""
    if pids := _pids(ARP_PID, str(ARP_WATCH)):
        return ok(msg="already running", pids=pids)
    if not ARP_WATCH.is_file():
        return err(f"not found: {ARP_WATCH}")
    r = _start_background(["sudo", "-E", "env", f"ARP_IFACE={iface}", sys.executable, str(ARP_WATCH)],
                          ARP_PID, ARP_LOG, f"start_arp iface={iface}")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_arp_detection")
def stop_arp_detection() -> str:
    """Stop the ARP-spoofing detector."""
    running = _sudo_stop(ARP_PID, ARP_WATCH)
    return ok(msg="stopped" if running else "arp detector was not running")


@mcp.tool("start_ssh_brute_detection")
def start_ssh_brute_detection(node: str = "", logfile: str = "/var/log/auth.log",
                              fail_threshold: int = 5) -> str:
    """Start real SSH brute-force detector (ssh_log_watch.py) reading a target's sshd log.
    - node:    Docker node name to read log from via `docker exec mn.<node>` (isolated log, recommended)
    - logfile: auth log path (default /var/log/auth.log)
    - fail_threshold: alert after this many 'Failed password' from one source within the window"""
    if pids := _pids(SSH_PID, str(SSH_WATCH)):
        return ok(msg="already running", pids=pids)
    if not SSH_WATCH.is_file():
        return err(f"not found: {SSH_WATCH}")
    env = ["env", f"SSHLOG_NODE={node}", f"SSHLOG_FILE={logfile}", f"SSH_FAIL_THRESH={int(fail_threshold)}"]
    r = _start_background(env + [sys.executable, str(SSH_WATCH)], SSH_PID, SSH_LOG,
                          f"start_ssh_brute node={node or '-'} file={logfile}")
    return ok(**{k: v for k, v in r.items() if k != "ok"}) if r["ok"] else err(r.pop("error"), **r)


@mcp.tool("stop_ssh_brute_detection")
def stop_ssh_brute_detection() -> str:
    """Stop the SSH brute-force detector."""
    killed = _stop(SSH_PID, str(SSH_WATCH))
    return ok(killed=killed, msg="stopped" if killed else "ssh-brute detector was not running")


@mcp.tool("extra_detectors_status")
def extra_detectors_status() -> str:
    """Return running status of the anomaly / ARP / SSH-brute detectors."""
    return ok(anomaly=bool(_pids(ANOMALY_PID, str(ANOMALY))),
              arp=bool(_pids(ARP_PID, str(ARP_WATCH))),
              ssh_brute=bool(_pids(SSH_PID, str(SSH_WATCH))))


if __name__ == "__main__":
    mcp.run(transport="stdio")
