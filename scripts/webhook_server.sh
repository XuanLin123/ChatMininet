#!/usr/bin/env bash
set -euo pipefail

# 由腳本自身位置推導專案根目錄(scripts/ 的上一層);PYTHON 可用環境變數覆寫
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
SCRIPT_PY="$PROJECT_ROOT/scripts/webhook_server.py"
LOG_FILE="$PROJECT_ROOT/scripts/logs/webhook.log"
PID_FILE="$PROJECT_ROOT/scripts/run/webhook_server.pid"

echo "[INFO] 清理舊的 Webhook 行程..."
fuser -k 8081/tcp 2>/dev/null || true

mkdir -p "$(dirname "$LOG_FILE")"
mkdir -p "$(dirname "$PID_FILE")"

> "$LOG_FILE"

echo "[INFO] 啟動 Flask Webhook Server..."
nohup "$PYTHON" "$SCRIPT_PY" >> "$LOG_FILE" 2>&1 &

PYTHON_PID=$!
echo $PYTHON_PID > "$PID_FILE"

sleep 3
if ps -p $PYTHON_PID > /dev/null; then
    echo "[SUCCESS] Webhook Server is running with PID: $PYTHON_PID"
    echo "[INFO] 查看日誌最後幾行："
    tail -n 5 "$LOG_FILE"
else
    echo "[ERROR] Webhook Server 啟動後立即崩潰了！"
    echo "[DEBUG] 日誌內容如下："
    cat "$LOG_FILE"
    exit 1
fi