# ChatMininet 監控堆疊（Prometheus + Grafana）

Faucet 控制面指標 ＋ 自製偵測事件指標 → Prometheus → Grafana 儀表板。
論文用的儀表板截圖在 `../../thesis_export_v2/figures/fig_grafana_dashboard.png`，
說明在 `../../thesis_export_v2/監控說明.md`。

## 元件

| 元件 | 埠 | 說明 |
|---|---|---|
| Faucet（既有容器） | 9302 | 控制器內建 Prometheus 匯出（packet-in、flowmod、dp_status、errors…） |
| `event_exporter.py` | 9305 | 自製，主機行程；讀 `scripts/logs/event_queue.jsonl`、掃 `/proc` 判偵測器存活 |
| Prometheus（容器 cm_prometheus） | 9090 | 每 5s 抓取上兩者，存 TSDB（保留 7 天） |
| Grafana（容器 cm_grafana） | 3000 | 儀表板；匿名 Viewer 已開（免登入看），admin/admin 可編輯 |
| image-renderer（容器 cm_renderer） | 8081 | 伺服器端渲染，供 `/render` 產生截圖 |

全部走 **host network**，故 Prometheus 能直接抓本機 9302/9305。

## 啟動 / 停止

```bash
# 前提：模擬環境已在跑（sudo ~/Desktop/myenv/bin/python3 experiments/run_headless.py，等 [READY]）
experiments/monitoring/start_monitoring.sh      # 起 exporter + Prometheus + Grafana(+renderer)
experiments/monitoring/stop_monitoring.sh       # 停（保留資料卷）
experiments/monitoring/stop_monitoring.sh --wipe  # 停並刪 Prometheus/Grafana 資料卷
```

入口：
- Grafana 儀表板 `http://127.0.0.1:3000/d/chatmininet-main`（匿名可看）
- Prometheus `http://127.0.0.1:9090`

## 產生論文截圖（伺服器端渲染）

**不要用瀏覽器 `--screenshot`**：Grafana 是 SPA，面板非同步繪製，前端截圖常得空白。
用 compose 內建的 `grafana-image-renderer` 伺服器端渲染：

```bash
curl -s -o out.png \
 "http://admin:admin@127.0.0.1:3000/render/d/chatmininet-main/chatmininet?orgId=1&from=now-20m&to=now&width=1600&height=1550&theme=light&tz=Asia%2FTaipei"
```

想在截圖裡看到「攻擊尖峰」：先跑一段攻擊再渲染。輔助腳本：

```bash
# 清殘留 → 重啟 exporter → 跑 ~45s SYN+ICMP flood → 渲染 PNG 到指定路徑
bash experiments/monitoring/_refresh_and_render.sh /path/to/out.png
```

## 指標速查（自製 exporter）

- `chatmininet_events_total{attack_type,src,iface,auto_blocked}` — 偵測事件累計（counter）
- `chatmininet_last_attack_pps{attack_type}` / `chatmininet_last_attack_ports{attack_type}` — 最近攻擊強度
- `chatmininet_detector_threshold{attack_type}` — 偵測門檻
- `chatmininet_detector_up{detector}` — 偵測器存活（guard/anomaly/sqli/ssh_log/arp）
- `chatmininet_last_event_age_seconds` — 距上次偵測秒數（以事件檔 mtime 計）

Faucet 常用：`of_packet_ins_total{dp_name="s1"}`、`of_flowmsgs_sent_total{dp_name="s1"}`、
`of_errors_total{dp_name="s1"}`、`dp_status{dp_name="s1"}`。

## 注意

- exporter 以 host 行程跑（需讀事件檔、掃 /proc），不在 compose 內。背景啟動請用 `setsid … < /dev/null &`（直接 `&` 會在工具結束時收到 SIGHUP 而死）。
- 清偵測器殘留請用**名稱比對**的 `pkill -x gawk` / `pkill -x tcpdump`，不要用 `pgrep -f '<字串>'`——該字串會同時命中你自己的 shell cmdline，導致誤殺自身。
- 檔名 `_refresh_demo.py`、`_refresh_and_render.sh` 為截圖輔助腳本，可留可刪。
