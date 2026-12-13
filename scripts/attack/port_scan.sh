#!/usr/bin/env bash
# port_scan.sh - 從 Mininet 節點對目標做 SYN port scan（偵察階段 / kill chain 第一步）。
#   優先用 nmap -sS；若無 nmap 則退回 hping3 --scan。兩者都會觸發 anomaly_watch 的 port_scan
#   （偵測機制＝同一來源短時間內觸及的相異目的埠數超過門檻）。
# usage: ./port_scan.sh [attacker_node] [target_ip] [port_range]
set -uo pipefail
NODE="${1:-Border}"; TARGET="${2:-192.168.20.100}"; RANGE="${3:-1-200}"

if command -v nmap >/dev/null 2>&1; then
  echo "[recon] nmap -sS  ${NODE} -> ${TARGET}  ports ${RANGE}"
  # -sS SYN 掃描, -T4 加速, -n 不做 DNS, -Pn 不先 ping（即使 host 看似 down 也掃）
  mx "$NODE" nmap -sS -T4 -n -Pn -p "$RANGE" "$TARGET" 2>&1 | grep -E "Nmap scan|open|scanned|Host is" | head -15 || true
else
  echo "[recon] hping3 --scan  ${NODE} -> ${TARGET}  ports ${RANGE}  (nmap 未安裝)"
  mx "$NODE" hping3 -S --scan "$RANGE" -i u1000 "$TARGET" 2>&1 | tail -5 || true
fi
