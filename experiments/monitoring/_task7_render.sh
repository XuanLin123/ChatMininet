#!/usr/bin/env bash
# Task7：5 個偵測器各自 setsid 分離啟動(不依附父程序 → 不會被 SIGHUP 收掉)，
# 跑安全的事件 burst，待偵測器全綠後伺服器端渲染 Grafana。
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY="${PY:-python3}"
OUT="$1"
LOG="$ROOT/experiments/raw"

echo "[1] 清舊偵測器"
sudo pkill -x gawk 2>/dev/null; sudo pkill -x tcpdump 2>/dev/null
for pat in anomaly_watch.py sql_def.py arp_watch.py ssh_log_watch.py s1_guard_watch.sh; do
  sudo pkill -f "$pat" 2>/dev/null
done
sleep 2

echo "[2] setsid 分離啟動 5 個偵測器"
sudo -E env MONITOR_IFACES=s1-eth3 setsid bash "$ROOT/scripts/monitor/s1_guard_watch.sh" >"$LOG/detector_guard.log" 2>&1 < /dev/null &
sudo -E env ANOMALY_IFACE=s1-eth3 setsid "$PY" "$ROOT/scripts/monitor/anomaly_watch.py" >"$LOG/detector_anomaly.log" 2>&1 < /dev/null &
sudo -E env SQLDEF_IFACE=s1-eth3 SQLDEF_HTTP_PORT=80 setsid "$PY" "$ROOT/scripts/monitor/sql_def.py" >"$LOG/detector_sqli.log" 2>&1 < /dev/null &
sudo -E env ARP_IFACE=s1-eth2 setsid "$PY" "$ROOT/scripts/monitor/arp_watch.py" >"$LOG/detector_arp.log" 2>&1 < /dev/null &
sudo -E setsid "$PY" "$ROOT/scripts/monitor/ssh_log_watch.py" >"$LOG/detector_sshlog.log" 2>&1 < /dev/null &
sleep 6
echo "    exporter 偵測器存活:"; curl -s http://127.0.0.1:9305/metrics | grep detector_up

echo "[3] 安全事件 burst（限速 SYN+ICMP 500pps 12s + sqli + arp_spoof）"
mx h1 timeout 12 hping3 -S -p 8080 -i u2000 192.168.20.100 >/dev/null 2>&1 &
mx h1 timeout 12 hping3 --icmp -i u2000 192.168.20.100 >/dev/null 2>&1 &
sleep 2
mx h1 curl -s -m3 -o /dev/null 'http://192.168.20.100:80/login.php?username=%27%20OR%20%271%27%3D%271&password=x' 2>/dev/null
mx h1 "$PY" "$ROOT/scripts/attack/arp_spoof.py" 192.168.10.11 192.168.10.1 8 >/dev/null 2>&1
sleep 12
mx h1 pkill -9 hping3 2>/dev/null

echo "[4] 偵測器存活(渲染前):"; curl -s http://127.0.0.1:9305/metrics | grep detector_up

echo "[5] 渲染 PNG"
sleep 3
URL="http://admin:admin@127.0.0.1:3000/render/d/chatmininet-main/chatmininet?orgId=1&from=now-15m&to=now&width=1600&height=1550&theme=light&tz=Asia%2FTaipei"
curl -s --max-time 90 -o "$OUT" "$URL"
file "$OUT"
echo done
