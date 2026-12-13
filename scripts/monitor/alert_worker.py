#!/usr/bin/env python3
"""alert_worker.py - watch the detector's event file and send Telegram alerts with Ban / Ignore buttons.

- Reads new JSON lines from scripts/logs/event_queue.jsonl (written by s1_guard_watch.sh).
- For each new "ban_pending" event, sends a Telegram message with inline buttons:
    callback_data "ban_<ip>"    → scripts/webhook_server.py runs ban_handler.sh
    callback_data "ignore_<ip>" → acknowledged only
- Events that already exist when the worker starts are NOT alerted (cold start).
Token / chat id come from agent/.env.
"""
import json
import os
import signal
import sys
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

SCRIPTS_DIR = Path(__file__).resolve().parents[1]           # .../ChatSDN/scripts
PROJECT_DIR = SCRIPTS_DIR.parent
load_dotenv(PROJECT_DIR / "agent" / ".env")

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID   = os.getenv("TELEGRAM_CHAT_ID", "")
TELE_BASE = f"https://api.telegram.org/bot{BOT_TOKEN}"

EVENT_FILE = Path(os.getenv("EVENT_FILE", SCRIPTS_DIR / "logs" / "event_queue.jsonl"))
LOGFILE    = SCRIPTS_DIR / "logs" / "alert_worker.log"
POLL_SEC   = 2


def _log(msg):
    LOGFILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOGFILE, "a", encoding="utf-8") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")


ATTACK_LABEL = {
    "syn_flood":  "🌊 SYN Flood",
    "ssh_brute":  "🔑 SSH Brute-force",
    "sqli":       "💉 SQL Injection",
    "icmp_flood": "🌊 ICMP Flood",
    "udp_flood":  "🌊 UDP Flood",
    "port_scan":  "🔍 Port Scan",
    "arp_spoof":  "🎭 ARP Spoofing",
}


def _send_alert(src_ip, pps, port, threshold, attack_type="", auto_blocked=False) -> bool:
    label = ATTACK_LABEL.get(attack_type, attack_type or "Abnormal traffic")
    status = "🔴 已自動封鎖 (high-risk)" if auto_blocked else "🟡 待確認 (按 Blockade 封鎖)"
    text = (f"⚠️ {label} detected\nsource: {src_ip}\nport: {port}\n"
            f"rate: {pps}/s\nthreshold: {threshold}\nstatus: {status}")
    payload = {"chat_id": CHAT_ID, "text": text}
    # 分級回應:高危已自動封鎖的事件只通知、不提供按鈕(人工只需知悉);
    # 待確認事件才附 Blockade/Ignore 按鈕交由人工/agent 決定。
    if not auto_blocked:
        payload["reply_markup"] = {"inline_keyboard": [[
            {"text": "Blockade", "callback_data": f"ban_{src_ip}"},
            {"text": "Ignore",   "callback_data": f"ignore_{src_ip}"},
        ]]}
    try:
        r = requests.post(f"{TELE_BASE}/sendMessage", json=payload, timeout=10)
        data = r.json()
        if not data.get("ok"):
            _log(f"sendMessage failed: {data.get('description')}")
        return bool(data.get("ok"))
    except Exception as e:
        _log(f"sendMessage exception: {str(e).replace(BOT_TOKEN, '<TOKEN>') if BOT_TOKEN else e}")
        return False


def _read_new_lines(offset: int):
    """Return (lines, new_offset). Handles the file being truncated/recreated."""
    try:
        size = EVENT_FILE.stat().st_size
    except FileNotFoundError:
        return [], 0
    if size < offset:          # truncated → start over from the beginning
        offset = 0
    with open(EVENT_FILE, "r", encoding="utf-8") as f:
        f.seek(offset)
        chunk = f.read()
        # only consume complete lines
        end = chunk.rfind("\n") + 1
        return chunk[:end].splitlines(), offset + len(chunk[:end].encode("utf-8"))


def main():
    if not BOT_TOKEN or not CHAT_ID:
        _log("TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing in agent/.env; exiting")
        print("TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing in agent/.env", file=sys.stderr)
        sys.exit(1)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    EVENT_FILE.touch(exist_ok=True)

    # cold start: skip everything already in the file
    offset = EVENT_FILE.stat().st_size
    _log(f"alert_worker started, watching {EVENT_FILE} from offset {offset}")

    while True:
        try:
            lines, offset = _read_new_lines(offset)
            for ln in lines:
                try:
                    ev = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if ev.get("action") != "ban_pending" or not ev.get("src"):
                    continue
                ok = _send_alert(ev["src"], ev.get("pps"), ev.get("port"),
                                 ev.get("threshold"), ev.get("attack_type", ""),
                                 ev.get("auto_blocked", False))
                _log(f"{'Alert sent' if ok else 'Alert FAILED'} for {ev['src']} "
                     f"({ev.get('attack_type','?')}, ts={ev.get('ts')})")
            time.sleep(POLL_SEC)
        except Exception as e:  # keep running
            _log(f"loop exception: {e}")
            time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    finally:
        _log("alert_worker stopped")
