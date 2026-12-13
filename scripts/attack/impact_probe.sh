#!/usr/bin/env bash
# impact_probe.sh - 服務影響探針：持續量測目標 web 服務的「可用性 + 延遲」，
#   用來證明攻擊是否真的打趴服務、以及封鎖後是否恢復（攻擊前/中/後對比）。
#   一邊跑此探針，另一個終端跑攻擊（combo_attack.sh / multi_flood.sh），即可即時看到退化。
#
# usage: ./impact_probe.sh [target] [probe_node] [interval_s] [duration_s]
#   target     : URL 或裸 IP（裸 IP → http://IP/）。預設 http://192.168.20.100/
#   probe_node : 從哪個 Mininet 節點探測（預設 h2，與攻擊者不同 → 代表「正常使用者」）
#   interval_s : 取樣間隔秒（預設 1）
#   duration_s : 總時長秒，0 = 持續到 Ctrl+C（預設 0）
#
# ⚠️ 要看得到影響：攻擊要打「探針量測的同一個 port/服務」。
#    例：探 http://192.168.20.10:80/ ，就 flood 80 → multi_flood.sh 192.168.20.10 80 ...
#
# CSV 輸出：scripts/logs/impact_probe.csv（ts_iso, epoch, ok, latency_ms）供 Grafana/分析用。

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-http://192.168.20.100/}"
NODE="${2:-h2}"
INTERVAL="${3:-1}"
DURATION="${4:-0}"
TIMEOUT="${PROBE_TIMEOUT:-2}"       # 單次請求逾時秒
CSV="$SCRIPT_DIR/../logs/impact_probe.csv"

case "$TARGET" in http://*|https://*) URL="$TARGET";; *) URL="http://${TARGET}/";; esac
mkdir -p "$(dirname "$CSV")"
echo "ts_iso,epoch,ok,latency_ms" > "$CSV"

total=0; okc=0; failc=0; sum_ms=0; max_ms=0
start_epoch=$(date +%s)

summary() {
  echo
  echo "========== 影響摘要 =========="
  echo "目標: $URL   探測節點: $NODE   樣本: $total"
  if [ "$total" -gt 0 ]; then
    rate=$(awk "BEGIN{printf \"%.1f\", $okc*100/$total}")
    echo "成功: $okc  失敗(逾時/拒絕): $failc   成功率: ${rate}%"
  fi
  if [ "$okc" -gt 0 ]; then
    avg=$(awk "BEGIN{printf \"%.0f\", $sum_ms/$okc}")
    echo "成功請求延遲: 平均 ${avg}ms  最大 ${max_ms}ms"
  fi
  echo "CSV: $CSV"
  echo "=============================="
  exit 0
}
trap summary INT TERM

echo "探針啟動：$NODE → $URL  (每 ${INTERVAL}s，逾時 ${TIMEOUT}s，Ctrl+C 結束看摘要)"
while true; do
  t0=$(date +%s.%N)
  if mx "$NODE" curl -s -o /dev/null -m "$TIMEOUT" "$URL" 2>/dev/null; then
    t1=$(date +%s.%N)
    ms=$(awk "BEGIN{printf \"%.0f\", ($t1-$t0)*1000}")
    okc=$((okc+1)); sum_ms=$((sum_ms+ms)); [ "$ms" -gt "$max_ms" ] && max_ms=$ms
    printf "[%s] \033[92mOK\033[0m   %sms\n" "$(date +%H:%M:%S)" "$ms"
    ok=1
  else
    failc=$((failc+1)); ms=$((TIMEOUT*1000))
    printf "[%s] \033[91mFAIL\033[0m (逾時/拒絕)\n" "$(date +%H:%M:%S)"
    ok=0
  fi
  total=$((total+1))
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$(date +%s),$ok,$ms" >> "$CSV"

  [ "$DURATION" -gt 0 ] && [ "$(( $(date +%s) - start_epoch ))" -ge "$DURATION" ] && summary
  sleep "$INTERVAL"
done
