#!/usr/bin/env bash
# 啟動 ChatMininet 監控堆疊：事件 exporter(主機行程) + Prometheus + Grafana(容器)
# 需先有模擬環境在跑（experiments/run_headless.py），Faucet 容器 9302 才有資料。
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
LOGDIR="$ROOT/experiments/raw"
mkdir -p "$LOGDIR"

echo "[1/3] 啟動事件 exporter (:9305) …"
if ss -ltn 2>/dev/null | grep -q ':9305'; then
  echo "      已在執行，略過。"
else
  EVENT_FILE="$ROOT/scripts/logs/event_queue.jsonl" \
    nohup python3 "$HERE/event_exporter.py" >"$LOGDIR/monitor_exporter.log" 2>&1 &
  sleep 1
  curl -s --max-time 3 http://127.0.0.1:9305/metrics >/dev/null \
    && echo "      exporter OK" || echo "      !! exporter 未回應，看 $LOGDIR/monitor_exporter.log"
fi

echo "[2/3] docker compose up -d (Prometheus + Grafana) …"
( cd "$HERE" && docker compose up -d )

echo "[3/3] 等待服務就緒 …"
for i in $(seq 1 30); do
  up_p=$(curl -s --max-time 2 http://127.0.0.1:9090/-/ready 2>/dev/null)
  up_g=$(curl -s --max-time 2 http://127.0.0.1:3000/api/health 2>/dev/null)
  [[ "$up_p" == *Ready* && "$up_g" == *database* ]] && break
  sleep 2
done
echo
echo "完成。入口："
echo "  Grafana    http://127.0.0.1:3000   (匿名可看；admin/admin 可編輯)"
echo "  儀表板     http://127.0.0.1:3000/d/chatmininet-main"
echo "  Prometheus http://127.0.0.1:9090"
echo
echo "停止：experiments/monitoring/stop_monitoring.sh"
