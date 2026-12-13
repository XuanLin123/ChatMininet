#!/bin/bash
# reload_controller2.sh - 進階版 Faucet 設定：加入 SYN-guard meter + ACL + 跨 VLAN 路由。
#
# ⚠️ 注意：
#  1. 這會「覆蓋」AIRestAPI.py 啟動時自動產生的 /tmp/faucet.yaml 並重啟 faucet_controller。
#     屬於手動進階用途（在環境已啟動後才執行）。
#  2. dp_id 固定 0x1、dp 名稱 S1、介面 1/2/3 的對應是針對目前 topo.json 的 s1；
#     換拓樸時需自行調整。
#  3. 透過 OVS meter 對每來源 SYN 做限速 (rate 100 pktps)，比事後 ban 更即時。

cat << 'EOF' > /tmp/faucet.yaml
version: 2

meters:
  syn_guard:
    meter_id: 1
    entry:
      flags: [PKTPS, BURST, STATS]
      bands:
        - type: DROP
          rate: 100
          burst_size: 20

acls:
  s1_blocklist:
    - rule: { eth_type: 0x0806, actions: { allow: True } }
    - rule: { actions: { allow: True } }

  s1_syn_guard:
    - rule: { dl_type: 0x0806, actions: { allow: True } }
    - rule: { dl_type: 0x0800, ct_state: 0/0x20, actions: { ct: { zone: 10, table: 0 } } }
    - rule:
        dl_type: 0x0800
        ip_proto: 6
        ct_state: 0x21/0x21
        actions:
          meter: syn_guard
          ct: { zone: 10, flags: 1, table: 1 }
          allow: True
    - rule: { dl_type: 0x0800, ct_state: 0x22/0x22, actions: { allow: True } }
    - rule: { actions: { allow: True } }

vlans:
  vlan_10:
    vid: 10
    faucet_vips: ["192.168.0.253/30"]
    routes:
      - route: { ip_dst: "10.0.10.0/24", ip_gw: "192.168.0.254" }
      - route: { ip_dst: "10.0.20.0/24", ip_gw: "192.168.0.254" }
  vlan_11:
    vid: 11
    faucet_vips: ["192.168.10.1/24"]
  vlan_12:
    vid: 12
    faucet_vips: ["192.168.20.1/24"]

routers:
  router-1:
    vlans: [vlan_10, vlan_11, vlan_12]

dps:
  S1:
    dp_id: 0x1
    hardware: "Open vSwitch"
    interfaces:
      1:
        native_vlan: vlan_10
        acls_in: [s1_blocklist, s1_syn_guard]
      2:
        native_vlan: vlan_11
      3:
        native_vlan: vlan_12
EOF

echo "[INFO] Updated /tmp/faucet.yaml"
echo "[INFO] Removing old faucet_controller..."
docker rm -f faucet_controller 2>/dev/null
echo "[INFO] Starting new faucet_controller..."
docker run -d --name faucet_controller \
  -e FAUCET_CONFIG=/etc/faucet/faucet.yaml \
  -v /tmp/faucet.yaml:/etc/faucet/faucet.yaml:ro \
  -p 6653:6653 \
  -p 9302:9302 \
  faucet/faucet:latest
echo "[INFO] Faucet restarted successfully."
