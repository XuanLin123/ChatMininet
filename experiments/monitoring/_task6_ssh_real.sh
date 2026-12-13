#!/usr/bin/env bash
# Task6：真實 sshd + 真實 auth.log 的 SSH 爆破偵測端到端驗證（升級 exp4 的合成 log 版）。
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY="${PY:-python3}"
EVENT="$ROOT/scripts/logs/event_queue.jsonl"
LOG="$ROOT/experiments/raw"

echo "[1] 啟動 ssh_log_watch（tail 真實 /var/log/auth.log）"
sudo pkill -f ssh_log_watch.py 2>/dev/null; sleep 1
sudo -E env SSHLOG_FILE=/var/log/auth.log setsid "$PY" "$ROOT/scripts/monitor/ssh_log_watch.py" \
  >"$LOG/detector_sshlog_real.log" 2>&1 < /dev/null &
sleep 3

before=$(wc -l < "$EVENT")
t0=$(date +%s)
echo "[2] 產生 7 次真實失敗 SSH 登入（sshpass 錯密碼 → 真實 sshd → 真實 auth.log）"
for i in $(seq 1 7); do
  sshpass -p wrongpass_$i ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    baduser@127.0.0.1 true 2>/dev/null
done
echo "[3] 等偵測（最多 20s）"
for i in $(seq 1 20); do
  sleep 1
  after=$(wc -l < "$EVENT")
  if [ "$after" -gt "$before" ]; then break; fi
done

echo "[4] 真實 auth.log 最近的 Failed password（證真實 sshd）"
sudo grep "Failed password" /var/log/auth.log | tail -4
echo "[5] 偵測事件（ssh_brute）"
tail -3 "$EVENT" | grep ssh_brute || tail -2 "$EVENT"
echo "[6] 偵測延遲 ≈ $(( $(date +%s) - t0 ))s（含 7 次登入時間）"
sudo pkill -f ssh_log_watch.py 2>/dev/null
echo done
