#!/usr/bin/env bash
# ssh_brute.sh - 從 Mininet 節點對目標 sshd 做密碼爆破（產生真實 Failed password）。觸發 ssh_log_watch。
# 需目標有 sshd、攻擊端有 sshpass。
# usage: ./ssh_brute.sh [attacker_node] [target_ip] [user] [tries]
set -uo pipefail
NODE="${1:-Border}"; TARGET="${2:-192.168.20.100}"; USER_="${3:-root}"; TRIES="${4:-8}"
echo "SSH brute ${NODE} -> ${USER_}@${TARGET} (${TRIES} tries)"
for i in $(seq 1 "$TRIES"); do
  mx "$NODE" sshpass -p "wrongpass${i}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
     -o PreferredAuthentications=password -o PubkeyAuthentication=no \
     "${USER_}@${TARGET}" "true" 2>/dev/null || true
done
echo "done"
