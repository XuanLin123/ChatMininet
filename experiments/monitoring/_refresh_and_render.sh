#!/usr/bin/env bash
# 清殘留 → 重啟 exporter → 跑短 burst → 伺服器端渲染 PNG
set -u
SELF=$$
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$1"   # 輸出 PNG 路徑

echo "[1] 清殘留偵測器(gawk/tcpdump/anomaly)…"
for p in $(pgrep -f 'ATYPE=|anomaly_watch.py|tcpdump.*s1-eth' 2>/dev/null); do
  [ "$p" = "$SELF" ] && continue
  sudo kill "$p" 2>/dev/null
done
sleep 1

echo "[2] 重啟事件 exporter…"
# 只殺 python 解譯器那支(cmdline 以 python3 開頭)，排除自身
for p in $(pgrep -x python3 2>/dev/null); do
  grep -qa 'event_exporter.py' "/proc/$p/cmdline" 2>/dev/null && kill "$p" 2>/dev/null
done
sleep 1
EVENT_FILE="$ROOT/scripts/logs/event_queue.jsonl" \
  setsid python3 "$ROOT/experiments/monitoring/event_exporter.py" \
  >"$ROOT/experiments/raw/monitor_exporter.log" 2>&1 < /dev/null &
disown
sleep 2
curl -s --max-time 3 http://127.0.0.1:9305/metrics | grep -q chatmininet \
  && echo "    exporter OK" || echo "    !! exporter 未回應"

echo "[3] 跑短 burst(約 45s)…"
sudo "$HOME/Desktop/myenv/bin/python3" "$ROOT/experiments/monitoring/_refresh_demo.py"

echo "[4] age 指標:"; curl -s http://127.0.0.1:9305/metrics | grep last_event_age

echo "[5] 伺服器端渲染 PNG…"
sleep 3
URL="http://admin:admin@127.0.0.1:3000/render/d/chatmininet-main/chatmininet?orgId=1&from=now-20m&to=now&width=1600&height=1550&theme=light&tz=Asia%2FTaipei"
curl -s --max-time 90 -o "$OUT" "$URL"
file "$OUT"
echo "done"
