#!/usr/bin/env bash
# 停止監控堆疊（保留 Prometheus/Grafana 資料卷；加 --wipe 連資料一併刪）
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "停止 Prometheus + Grafana …"
if [[ "${1:-}" == "--wipe" ]]; then
  ( cd "$HERE" && docker compose down -v )
else
  ( cd "$HERE" && docker compose down )
fi
echo "停止事件 exporter …"
for p in $(pgrep -f 'event_exporter.py' 2>/dev/null); do kill "$p" 2>/dev/null; done
echo "完成。"
