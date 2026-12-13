#!/usr/bin/env bash
# ban_handler.sh - 封鎖指定來源 IP to 指定埠（PORT 可選）

set -euo pipefail

BR="s1"
SRC="${1:-}"      # 來源 IP，或 MAC（含 ':' 時視為 MAC 模式，用於 L2 攻擊如 ARP spoofing）
PORT="${2:-}"
BAN_TIMEOUT="${BAN_TIMEOUT:-60}"   # 預設封鎖(秒)

# 註：不綁 in_port。來源可能從任一介面進入 s1（外部 Border=eth1、內部 h1/h2 經 eth2…），
#     只比對 nw_src / dl_src 才能不論攻擊來自哪個方向都擋得掉。
if [[ -z "$SRC" ]]; then
  echo "[BAN_HANDLER] ❌ Did not provide IP/MAC，end"
  exit 1
fi

if [[ "$SRC" == *:* ]]; then
  echo "[BAN_HANDLER] ✅ 阻擋 MAC $SRC (L2, timeout=$BAN_TIMEOUT)"
  FLOW="table=0,priority=65535,dl_src=${SRC},hard_timeout=${BAN_TIMEOUT},actions=drop"
elif [[ -z "$PORT" ]]; then
  echo "[BAN_HANDLER] 🚫 Did not provide PORT，改為封鎖該 IP 全部流量"
  FLOW="table=0,priority=65535,ct_state=-trk,ip,nw_src=${SRC},hard_timeout=${BAN_TIMEOUT},actions=drop"
else
  echo "[BAN_HANDLER] ✅ 阻擋 $SRC → tcp/$PORT (timeout=$BAN_TIMEOUT)"
  FLOW="table=0,priority=65535,ct_state=-trk,ip,nw_proto=6,nw_src=${SRC},tp_dst=${PORT},hard_timeout=${BAN_TIMEOUT},actions=drop"
fi

if sudo ovs-ofctl -O OpenFlow13 add-flow "$BR" "$FLOW"; then
  echo "[BAN_HANDLER] ✅ 已加入封鎖規則: $FLOW"
else
  echo "[BAN_HANDLER] ❌ 加入封鎖失敗"
  exit 1
fi

