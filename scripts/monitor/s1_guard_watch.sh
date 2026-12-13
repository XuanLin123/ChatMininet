#!/usr/bin/env bash
# s1_guard_watch.sh - 連線速率守門員 (SYN flood + SSH 爆破，網路側偵測)
#   機制：數「每來源對受保護埠的新連線 (SYN) 速率」，超過門檻就寫一筆事件到 EVENT_FILE，
#         由 alert_worker.py 發 Telegram 告警，再由按鈕 / ban_ip 下 OpenFlow drop。
#   stdout/stderr: 每秒 [INFO]/[ALERT]/[RECOVER]
#
# 監聽介面預設 s1-eth3（受害者/伺服器側）：不論攻擊來自外部 (Border) 或內部 (h1/h2)，
# 只要打向該側的受保護服務都抓得到。可用 MONITOR_IFACES 覆寫。
#
# Env:
#   MONITOR_IFACES  空白分隔的介面清單 (預設 "s1-eth3")
#   GUARD_SPEC      空白分隔的 "port:threshold:attack_type" (預設見下)
#   THRESH          syn_flood 預設門檻 (給 GUARD_SPEC 預設值用，向後相容)
#   SSH_THRESH      ssh_brute 預設門檻
#   BAN_TEMP_DURATION  封鎖秒數 (寫進事件供參考)
#   EVENT_FILE      事件輸出檔

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BR="s1"
THRESH=${THRESH:-30}
SSH_THRESH=${SSH_THRESH:-10}
read -r -a MONITOR_IFACES <<< "${MONITOR_IFACES:-s1-eth3}"
read -r -a GUARD_SPEC <<< "${GUARD_SPEC:-8080:${THRESH}:syn_flood 22:${SSH_THRESH}:ssh_brute}"
BAN_TEMP_DURATION=${BAN_TEMP_DURATION:-60}
EVENT_FILE="${EVENT_FILE:-$SCRIPT_DIR/../logs/event_queue.jsonl}"

mkdir -p "$(dirname "$EVENT_FILE")"
touch "$EVENT_FILE"

log(){ echo "[$(date +'%F %T')] $*"; }
need_cmd(){ command -v "$1" >/dev/null 2>&1 || { echo "缺少指令：$1"; exit 1; }; }
need_cmd tcpdump; need_cmd gawk; need_cmd ovs-ofctl; need_cmd stdbuf

# 結束時清掉背景的 sudo tcpdump（root 權限，一般 kill 殺不到，用 sudo pkill）
cleanup(){
  trap - TERM INT EXIT
  for IF in "${MONITOR_IFACES[@]}"; do
    sudo pkill -f "tcpdump -nn -tt -U -i ${IF} " 2>/dev/null || true
  done
  kill 0 2>/dev/null || true
}
trap cleanup TERM INT EXIT

if ! sudo ovs-vsctl br-exists "$BR"; then
  echo "[ERROR] bridge $BR not found (is Platform.py running?)"; exit 1
fi
for IF in "${MONITOR_IFACES[@]}"; do
  ip link show "$IF" >/dev/null 2>&1 || { echo "[ERROR] interface $IF not found"; exit 1; }
done

log "開始監控：IFACES=${MONITOR_IFACES[*]}  SPEC=[${GUARD_SPEC[*]}]  events → $EVENT_FILE"

# 對每個 (介面 × 受保護埠) 啟動一條 tcpdump|gawk pipeline
for IF in "${MONITOR_IFACES[@]}"; do
  for SPEC in "${GUARD_SPEC[@]}"; do
    PORT="${SPEC%%:*}"; rest="${SPEC#*:}"
    PTHRESH="${rest%%:*}"; ATYPE="${rest#*:}"
    [ -z "$PORT" ] && continue
    stdbuf -oL -eL sudo tcpdump -nn -tt -U -i "$IF" \
      "tcp dst port ${PORT} and (tcp[13] & 2 != 0) and (tcp[13] & 16 == 0)" |
    gawk -v PORT="$PORT" -v THRESH="$PTHRESH" -v ATYPE="$ATYPE" -v IFACE="$IF" \
         -v FILE="$EVENT_FILE" -v BAN="$BAN_TEMP_DURATION" '
      BEGIN { CUR=0; }
      {
        t=int($1);
        if (CUR==0) CUR=t;
        if (t>CUR) {
          for (ip in CNT) {
            cnt=CNT[ip]+0;
            key=ip":"PORT;
            if (cnt > THRESH) {
              printf("[ALERT] %s %s → tcp/%s rate=%d/s (threshold=%d, if=%s)\n", ATYPE, ip, PORT, cnt, THRESH, IFACE) > "/dev/stderr";
              if (STATE[key] != "alert") {   # 只在第一次超標時寫事件
                now=strftime("%Y-%m-%dT%H:%M:%SZ", systime());
                json=sprintf("{\"ts\":\"%s\",\"attack_type\":\"%s\",\"port\":%s,\"src\":\"%s\",\"pps\":%d,\"threshold\":%d,\"iface\":\"%s\",\"action\":\"ban_pending\"}", now, ATYPE, PORT, ip, cnt, THRESH, IFACE);
                print json >> FILE;
                fflush(FILE);
              }
              STATE[key]="alert";
            } else {
              if (STATE[key] == "alert")
                printf("[RECOVER] %s %s → tcp/%s rate=%d/s\n", ATYPE, ip, PORT, cnt) > "/dev/stderr";
              else
                printf("[INFO] %s %s → tcp/%s rate=%d/s\n", ATYPE, ip, PORT, cnt) > "/dev/stderr";
              STATE[key]="normal";
            }
          }
          delete CNT;
          CUR=t;
        }
        if (match($0,/ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+[[:space:]]*>/,M)) {
          CNT[M[1]]++;
        }
      }
    ' &
  done
done

wait
