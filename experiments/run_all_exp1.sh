#!/usr/bin/env bash
# run_all_exp1.sh - 批次執行實驗一（表4-5）：七類攻擊 strong(10) + normal(10)，
#   並對速率/計數型偵測器做 near(近門檻,每級3次) 以畫敏感度圖。
# 逐攻擊完成即落地 results/*.csv，部分失敗不影響其他。
set +e
cd "$(dirname "$0")"
PY=~/Desktop/myenv/bin/python3
LOG=results/run_all_exp1.log
: > "$LOG"
QFULL=raw/event_queue_exp1.jsonl

clear_flows(){ sudo ovs-ofctl -O OpenFlow13 del-flows s1 "priority=65535" 2>/dev/null; }

run(){  # attack mode trials
  echo "===== $(date +%T) $1 $2 $3 =====" | tee -a "$LOG"
  clear_flows
  timeout 1800 "$PY" exp1_detection.py "$1" "$2" "$3" >>"$LOG" 2>&1
  echo "  exit=$? ; events累計=$(wc -l < ../scripts/logs/event_queue.jsonl 2>/dev/null)" | tee -a "$LOG"
}

# 開頭清空事件佇列（保留為本批次 raw）
sudo truncate -s 0 ../scripts/logs/event_queue.jsonl

STRONG=10; NORMAL=10; NEAR=3

for atk in syn_flood ssh_net icmp_flood udp_flood port_scan arp_spoof sqli; do
  run "$atk" strong "$STRONG"
  run "$atk" normal "$NORMAL"
done

# 近門檻（僅速率/計數型）
for atk in syn_flood ssh_net icmp_flood udp_flood port_scan; do
  run "$atk" near "$NEAR"
done

# 保存完整事件佇列為 raw 證據
cp ../scripts/logs/event_queue.jsonl "$QFULL" 2>/dev/null
echo "===== $(date +%T) ALL DONE =====" | tee -a "$LOG"
ls -la results/*.csv | tee -a "$LOG"
