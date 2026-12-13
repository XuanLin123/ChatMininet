#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChatMininet 事件 Prometheus Exporter（純標準庫，無第三方相依）

把偵測系統的三個資料源轉成 Prometheus 指標，供 Prometheus 抓取、Grafana 呈現：
  1. scripts/logs/event_queue.jsonl  —— 偵測事件流（主要資料源）
  2. 偵測器行程存活（掃 /proc，對應 scripts/monitor/*）
  3. 受測服務可用性探針（可選，對 TARGET_URL 做 HTTP 探測）

設計重點：
  - 每次被抓取（/metrics）時「重讀整份事件檔」重算累計計數器，
    因此 Prometheus 的 rate()/increase() 可直接用於偵測速率。
  - 事件檔很小（數十 KB），重讀成本可忽略。
  - 完全標準庫，交接後任何 Python3 皆可跑，不需 pip 安裝。

環境變數：
  EVENT_FILE   事件檔路徑（預設 <repo>/scripts/logs/event_queue.jsonl）
  LISTEN_PORT  監聽埠（預設 9305）
  TARGET_URL   可選；設了就對它做 HTTP 探針（例 http://192.168.20.100:8080/）
  PROBE_NODE   可選；若探針要在某 Mininet 節點命名空間內發出，填節點名（用 mx）
"""
import json
import os
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVENT_FILE = Path(os.environ.get("EVENT_FILE", ROOT / "scripts" / "logs" / "event_queue.jsonl"))
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "9305"))
TARGET_URL = os.environ.get("TARGET_URL", "").strip()
PROBE_NODE = os.environ.get("PROBE_NODE", "").strip()

# 偵測器行程 → 指標標籤名（比對 /proc/<pid>/cmdline）
DETECTORS = {
    "guard": "s1_guard_watch.sh",
    "anomaly": "anomaly_watch.py",
    "sqli": "sql_def.py",
    "ssh_log": "ssh_log_watch.py",
    "arp": "arp_watch.py",
}

_SCRAPES = 0


def _esc(v: str) -> str:
    """Prometheus 標籤值轉義。"""
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def read_events():
    """重讀事件檔，回傳 (計數字典, 最新事件 epoch, 解析行數, 各類型最近強度)。
    counts 鍵 = (attack_type, src, iface, auto_blocked)；
    intensity 鍵 = attack_type → {"pps":.., "ports":.., "threshold":..}（取該類型最後一筆）。"""
    counts = {}
    intensity = {}
    parsed = 0
    last_epoch = 0.0
    if not EVENT_FILE.exists():
        return counts, last_epoch, parsed, intensity
    try:
        raw = EVENT_FILE.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return counts, last_epoch, parsed, intensity
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        parsed += 1
        at = str(ev.get("attack_type", "unknown"))
        src = str(ev.get("src", "unknown"))
        iface = str(ev.get("iface", "unknown"))
        ab = "true" if ev.get("auto_blocked") else "false"
        counts[(at, src, iface, ab)] = counts.get((at, src, iface, ab), 0) + 1
        # 最近強度（pps 或 distinct_ports），供「實測強度 vs 門檻」面板
        info = intensity.setdefault(at, {})
        if "pps" in ev and ev.get("pps") is not None:
            info["pps"] = float(ev.get("pps") or 0)
        if "distinct_ports" in ev and ev.get("distinct_ports") is not None:
            info["ports"] = float(ev.get("distinct_ports") or 0)
        if "threshold" in ev and ev.get("threshold") is not None:
            info["threshold"] = float(ev.get("threshold") or 0)
        ts = ev.get("ts")
        if ts:
            try:
                # 格式 2026-11-17T14:50:38Z（UTC）
                t = time.strptime(ts.replace("Z", "UTC"), "%Y-%m-%dT%H:%M:%S%Z")
                last_epoch = max(last_epoch, time.mktime(t) - time.timezone)
            except Exception:
                pass
    return counts, last_epoch, parsed, intensity


def detector_status():
    """掃 /proc 判斷各偵測器是否存活。"""
    alive = {k: 0 for k in DETECTORS}
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
            except Exception:
                continue
            for name, pat in DETECTORS.items():
                if pat in cmd:
                    alive[name] = 1
    except Exception:
        pass
    return alive


def probe_target():
    """可選：對 TARGET_URL 做 HTTP 探針，回傳 (ok, latency_ms) 或 None。"""
    if not TARGET_URL:
        return None
    probe = (f"curl -s -o /dev/null -w '%{{http_code}} %{{time_total}}' "
             f"--max-time 2 {TARGET_URL}")
    cmd = (["/usr/bin/mx", PROBE_NODE, "bash", "-lc", probe]
           if PROBE_NODE else ["bash", "-lc", probe])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=4).stdout.strip()
        code, t = out.split()
        ok = 1 if code.startswith("2") else 0
        return ok, float(t) * 1000.0
    except Exception:
        return 0, 0.0


def build_metrics():
    global _SCRAPES
    _SCRAPES += 1
    counts, last_epoch, parsed, intensity = read_events()
    now = time.time()
    lines = []

    lines.append("# HELP chatmininet_events_total 偵測事件累計數（依攻擊類型/來源/介面/是否自動封鎖）")
    lines.append("# TYPE chatmininet_events_total counter")
    for (at, src, iface, ab), n in sorted(counts.items()):
        lines.append(
            f'chatmininet_events_total{{attack_type="{_esc(at)}",src="{_esc(src)}",'
            f'iface="{_esc(iface)}",auto_blocked="{ab}"}} {n}')

    lines.append("# HELP chatmininet_events_parsed 本輪解析的事件總行數")
    lines.append("# TYPE chatmininet_events_parsed gauge")
    lines.append(f"chatmininet_events_parsed {parsed}")

    # 距上次偵測：以事件檔 mtime 為準（牆鐘可靠，不受事件內 ts 時區標示不一致影響）
    lines.append("# HELP chatmininet_last_event_age_seconds 距最近一筆偵測事件寫入的秒數（無事件為 -1）")
    lines.append("# TYPE chatmininet_last_event_age_seconds gauge")
    try:
        age = max(0.0, now - EVENT_FILE.stat().st_mtime) if EVENT_FILE.exists() and parsed > 0 else -1
    except Exception:
        age = -1
    lines.append(f"chatmininet_last_event_age_seconds {age:.1f}")

    lines.append("# HELP chatmininet_last_attack_pps 各攻擊類型最近一次偵測到的封包速率（pps）")
    lines.append("# TYPE chatmininet_last_attack_pps gauge")
    for at, info in sorted(intensity.items()):
        if "pps" in info:
            lines.append(f'chatmininet_last_attack_pps{{attack_type="{_esc(at)}"}} {info["pps"]:.0f}')

    lines.append("# HELP chatmininet_last_attack_ports 各攻擊類型最近一次偵測到的相異埠數")
    lines.append("# TYPE chatmininet_last_attack_ports gauge")
    for at, info in sorted(intensity.items()):
        if "ports" in info:
            lines.append(f'chatmininet_last_attack_ports{{attack_type="{_esc(at)}"}} {info["ports"]:.0f}')

    lines.append("# HELP chatmininet_detector_threshold 各攻擊類型偵測門檻（事件所載）")
    lines.append("# TYPE chatmininet_detector_threshold gauge")
    for at, info in sorted(intensity.items()):
        if "threshold" in info and info["threshold"] > 0:
            lines.append(f'chatmininet_detector_threshold{{attack_type="{_esc(at)}"}} {info["threshold"]:.0f}')

    lines.append("# HELP chatmininet_detector_up 偵測器行程是否存活（1=存活）")
    lines.append("# TYPE chatmininet_detector_up gauge")
    for name, up in detector_status().items():
        lines.append(f'chatmininet_detector_up{{detector="{name}"}} {up}')

    pr = probe_target()
    if pr is not None:
        ok, lat = pr
        lines.append("# HELP chatmininet_service_up 受測服務 HTTP 探針是否成功（1=可用）")
        lines.append("# TYPE chatmininet_service_up gauge")
        lines.append(f"chatmininet_service_up {ok}")
        lines.append("# HELP chatmininet_service_latency_ms 受測服務 HTTP 回應延遲（毫秒）")
        lines.append("# TYPE chatmininet_service_latency_ms gauge")
        lines.append(f"chatmininet_service_latency_ms {lat:.1f}")

    lines.append("# HELP chatmininet_exporter_scrapes_total exporter 被抓取次數")
    lines.append("# TYPE chatmininet_exporter_scrapes_total counter")
    lines.append(f"chatmininet_exporter_scrapes_total {_SCRAPES}")

    return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.rstrip("/") in ("/metrics", ""):
            body = build_metrics().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass  # 安靜


def main():
    print(f"[event_exporter] EVENT_FILE={EVENT_FILE}")
    print(f"[event_exporter] listening on :{LISTEN_PORT}/metrics"
          + (f"  TARGET_URL={TARGET_URL}" if TARGET_URL else ""))
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
