#!/usr/bin/env bash
# run_ext_exp1.sh - 外部攻擊版實驗一：攻擊者 client_ext(10.0.20.10) → HTTP(192.168.20.100)，
#   6 類攻擊（不含 ARP：ARP 屬 L2/同網段，外部節點本質上無法對內網做）；strong(10)+normal(10)。
#   輸出檔以 _ext 標記（EXP_ORIGIN=ext）。近門檻沿用內部版，不重跑。
set +e
cd "$(dirname "$0")"
PY=~/Desktop/myenv/bin/python3
LOG=results/run_ext_exp1.log
: > "$LOG"
export EXP_ATTACKER=client_ext
export EXP_ATTACKER_IP=10.0.20.10
export EXP_ORIGIN=ext

clear_flows(){ sudo ovs-ofctl -O OpenFlow13 del-flows s1 "priority=65535" 2>/dev/null; }

run(){
  echo "===== $(date +%T) [EXT] $1 $2 $3 =====" | tee -a "$LOG"
  clear_flows
  timeout 1800 "$PY" exp1_detection.py "$1" "$2" "$3" >>"$LOG" 2>&1
  echo "  exit=$? ; events累計=$(wc -l < ../scripts/logs/event_queue.jsonl 2>/dev/null)" | tee -a "$LOG"
}

for atk in syn_flood ssh_net icmp_flood udp_flood port_scan sqli; do
  run "$atk" strong 10
  run "$atk" normal 10
done

cp ../scripts/logs/event_queue.jsonl raw/event_queue_ext.jsonl 2>/dev/null
echo "===== $(date +%T) EXT DONE =====" | tee -a "$LOG"
ls -la results/exp1_*_ext.csv 2>/dev/null | tee -a "$LOG"
