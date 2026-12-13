# ChatSDN 安全演練與防禦架構說明書

本文件描述 ChatSDN 目前**已實作**的攻防演練系統：在 Mininet/Containernet + Faucet(SDN) 環境中，
由自訂偵測器偵測攻擊、寫入事件佇列、經 Telegram 告警，再以 OpenFlow 流表封鎖來源，
整條流程可由 LLM Agent（透過 MCP 工具）或 Telegram 按鈕操作。

> 攻擊腳本在 `scripts/attack/`，偵測/回應在 `scripts/monitor/` 與 `scripts/ban_handler.sh`，
> Agent 控制介面在 `agent/MCPserver/Monitor_server.py`。手動操作流程見 `TEST.md`。

---

## 一、系統架構

### 拓樸（`Platform-Data/topo.json`）
```
         外部區 (r1 側)                    內部區 (s1/Faucet 側)
 HTTP_ext(10.0.10.10)─s4┐                ┌s2─ h1(192.168.10.10) / h2(192.168.10.11)
 client_ext(10.0.20.10)─s5┘─ r1 ─ Border ─ s1(L3/Faucet) ┤
                                             └s3─ HTTP(192.168.20.100)
                                                  web1(192.168.20.10) / db1(192.168.20.101)  ← LAMP
```
- **s1** 是 L3 交換機，由 **Faucet** 控制器（docker 容器，OpenFlow13）負責 VLAN 間路由與流表下發。
- **Border / r1** 是 LinuxRouter，靜態路由已在 topo.json 宣告，外部可連到內網對外服務（維持「路由全通、安全交給防禦層」模型）。
- 受保護目標（web/db/HTTP）在 s1-eth3 後方；內部攻擊者 h1/h2 在 s1-eth2 後方。

### 防禦資料流
```
偵測器(scripts/monitor/*) ─▶ 事件佇列 event_queue.jsonl (每筆含 attack_type)
   ├─▶ alert_worker.py ─▶ Telegram 告警 (Blockade / Ignore 按鈕)
   │        └─ 使用者按 Blockade ─▶ webhook_server.py ─▶ ban_handler.sh
   └─▶ Agent 讀 get_watch_status 判讀 ─▶ ban_ip / ban_mac
                                           └─▶ ban_handler.sh ─▶ OpenFlow drop (s1)
```

### 元件對照
| 層 | 元件 | 說明 |
|---|---|---|
| 偵測 | `s1_guard_watch.sh` | 連線速率守門員：SYN flood (tcp/8080) + SSH 連線速率 (tcp/22)，監聽 s1-eth3 |
| 偵測 | `anomaly_watch.py` | ICMP flood / UDP flood / Port scan，監聽 s1-eth3 |
| 偵測 | `sql_def.py` | SQL injection 特徵比對 (scapy DPI)，監聽 s1-eth3，**自動封鎖** |
| 偵測 | `ssh_log_watch.py` | 真·SSH 爆破：讀目標 sshd log 數登入失敗 |
| 偵測 | `arp_watch.py` | ARP spoofing：IP-MAC 綁定衝突，監聽 s1-eth2 |
| 告警 | `alert_worker.py` | 讀事件佇列 → Telegram 告警（帶按鈕）|
| 回應 | `ban_handler.sh` | OpenFlow drop：by IP（L3）或 by MAC（L2），預設 60 秒自動解除 |
| 回應(進階) | `reload_controller2.sh` | 手動：Faucet 加 SYN-guard meter 限速 + ACL |
| 控制 | `Monitor_server.py` (MCP) | Agent 操作介面：啟停各偵測器、查狀態、下封鎖 |

---

## 二、回應政策（高危自動擋、其餘人工確認）

依「偵測信心 × 危害程度」決定是否自動封鎖：

| 攻擊 | 偵測方式 | 信心 | 政策 |
|---|---|---|---|
| **SQL injection** | 特徵比對 (DPI) | 高 | **自動封鎖整個來源 IP** |
| **ARP spoofing** | IP-MAC 衝突 | 高 | 盡快封鎖（by MAC，`ban_mac`）|
| SYN flood / ICMP / UDP flood | 速率門檻 | 中 | **告警 → 人工/Agent 確認** |
| SSH 爆破 | sshd log 失敗次數 | 中高 | 告警 → 人工/Agent 確認 |
| Port scan | 相異目的埠數 | 中 | 僅告警/觀察（偵察行為）|

- 自動封鎖事件帶 `auto_blocked=true`，Telegram 標「🔴 已自動封鎖」。
- 待確認事件帶 `auto_blocked=false`，標「🟡 待確認」，附 Blockade 按鈕。

---

## 三、七種攻防情境

> 預設攻擊者 `h1`（內部，192.168.10.10）；目標 `web1` 192.168.20.10 或 `HTTP` 192.168.20.100。

### 1. SYN Flood（DoS）
- **原理**：大量偽造 SYN 不回 ACK，耗盡半連接隊列。
- **攻擊（單一來源）**：`bash scripts/attack/syn_flood.sh h1 192.168.20.10 8080 6 1000`
- **攻擊（多來源並行，衝擊更明顯）**：
  `bash scripts/attack/multi_flood.sh 192.168.20.100 8080 8 h1 h2 Border`
  同時從多個節點對同一目標 flood；偵測端應對**每個來源各產生一筆事件**。
- **偵測**：`s1_guard_watch.sh` 數每來源打 tcp/8080 的 SYN 速率 > 30/s。
- **回應**：告警 → 按 Blockade / `ban_ip` → s1 下 drop。
- **註**：目標若開著 Linux SYN cookies（預設），SYN flood 打不動服務（屬正常防禦）；
  要演示「服務被打趴 → 恢復」須先關掉目標 syncookies，詳見下方「影響驗證」。

### 2. ICMP Flood / 3. UDP Flood（volumetric DoS）
- **原理**：以 ICMP/UDP 封包淹沒目標。
- **攻擊**：`bash scripts/attack/flood.sh h1 192.168.20.10 icmp 6`、`... udp 6 53`
- **偵測**：`anomaly_watch.py` 數每來源封包速率（icmp > 50/s、udp > 100/s）。
- **回應**：同上（人工確認）。

### 4. Port Scan（偵察）
- **原理**：對目標多個埠發 SYN 探測開放服務。
- **攻擊**：`bash scripts/attack/port_scan.sh h1 192.168.20.10 1-120`
  - 優先使用 **nmap -sS**（SYN 掃描，`-T4 -n -Pn`）；若節點無 nmap 則自動退回 `hping3 --scan`。
- **偵測**：`anomaly_watch.py` 數每來源 5 秒內相異目的埠 > 20。
- **回應**：僅告警（偵察通常不自動封鎖）。

### 5. ARP Spoofing（L2 中間人）
- **原理**：偽造 ARP 冒充 gateway，攔截同網段流量。
- **攻擊**：`mx h1 ~/Desktop/myenv/bin/python3 scripts/attack/arp_spoof.py 192.168.10.11 192.168.10.1 4`
- **偵測**：`arp_watch.py`（監聽 s1-eth2）發現同一 IP 被不同 MAC 宣告。
- **回應**：`ban_mac`（依 dl_src 下 drop，因 ARP 是 L2）。

### 6. SSH 爆破（未授權存取）
- **原理**：對 sshd (port 22) 字典猜密碼。
- **攻擊（真實）**：`bash scripts/attack/ssh_brute.sh h1 <target> root 8`（需目標有 sshd + sshpass）。
- **偵測**：`ssh_log_watch.py` 讀目標 sshd log，數同來源「Failed password」> 5 次/30 秒。
  - 註：Mininet plain host 的 `/var/log/auth.log` 與宿主機共用，建議目標用 Docker 節點（log 隔離）。
- **回應**：告警 → 人工/Agent 確認封鎖。

### 7. SQL Injection（資料庫滲透）
- **原理**：登入參數未過濾，注入 `' OR '1'='1` 繞過驗證或竊取資料。
- **攻擊**：`mx h1 ~/Desktop/myenv/bin/python3 scripts/attack/sql_atk.py http://192.168.20.10/login.php`
- **偵測**：`sql_def.py`（scapy DPI）比對 HTTP payload 的 SQLi 特徵關鍵字。
- **回應**：**偵測即自動封鎖整個來源 IP**（高危政策），並同時送 Telegram 通知。

### 一鍵複合攻擊（kill chain）
```bash
bash scripts/attack/combo_attack.sh Border 192.168.20.100 192.168.20.10
# 四階段：[1/4] 偵察(nmap port scan) → [2/4] SYN flood → [3/4] SSH 爆破 → [4/4] SQL injection
```
- 參數：`combo_attack.sh [攻擊者 node] [web_ip] [ssh_target_ip]`，預設攻擊者 `Border`、web 目標 `192.168.20.100`。
- **偵察(port scan)放第一步**：純探測、不觸發封鎖，符合真實攻擊順序（對應你要的「nmap 起手」）。
- **SQLi 放最後**：它會封鎖整個來源 IP，先跑會擋掉後續同源攻擊。

### 影響驗證（服務可用性探針）
一邊跑攻擊、另一個終端跑探針，即可量到「攻擊前 / 中 / 後」的服務可用性與延遲：
```bash
# 終端 A：持續量目標 web 服務（正常使用者視角 h2），寫 CSV 供 Grafana/分析
bash scripts/attack/impact_probe.sh http://192.168.20.100:80/ h2 1 0
# 終端 B：對「同一個 port」發動攻擊才看得到影響
bash scripts/attack/multi_flood.sh 192.168.20.100 80 8 h1 Border
```
- 探針輸出 `scripts/logs/impact_probe.csv`（`ts_iso, epoch, ok, latency_ms`），結束印成功率/延遲摘要。
- ⚠️ 攻擊的 port 要與探針量測的 port 一致才有效果。

---

## 四、操作方式

- **本機 Agent（自然語言）**：「啟動所有攻擊偵測器和告警服務」「現在偵測到哪些攻擊」「把那個來源擋掉」。
  Agent 依 `agent/skills/security-skill` 的回應政策調度 `Monitor_server.py` 的 MCP 工具。
- **Telegram — 告警與一鍵回應**：收到各攻擊告警 → 按 **Blockade / Ignore** 決定是否封鎖（webhook → `ban_handler.sh`）。
- **Telegram — 遠端操作 Agent（`/cm`）**：webhook 也接 `/cm` 指令，可在對話框**遠端驅動 Agent 問答與執行**，能力與本機 Agent 相同：
  - `/cm start` / `/cm stop` / `/cm status`：啟停/查詢遠端 Agent 行程。
  - `/cm do <自然語言>`：問答或執行，例如
    `/cm do 建立 LAMP stack web1 192.168.20.10 db1 192.168.20.101`（建服務）、
    `/cm do 新增 h9 接到 s2 設 IP 192.168.10.9/24`（改拓樸）、
    `/cm do 現在偵測到哪些攻擊`（查監控）。
  - 僅 `.env` 的 `TELEGRAM_CHAT_ID` 指定對話可下指令；需先完成 ngrok + webhook 設定。
- **手動 / 直接驗證**：見 `TEST.md`（含 `ovs-ofctl dump-flows`、`event_queue.jsonl` 等）。

---

## 五、已知限制

- **偵測**：目前為固定門檻，`--rand-source` flood 與 Slowloris 這類可繞過。
- **SQLi 偵測**：關鍵字比對屬示範等級，易被編碼繞過。
- **回應**：目前只有「drop 封鎖」一級（無分級限速/導流）。
- **評估**：服務可用性探測已有 `impact_probe.sh`（出 CSV）；量化指標（偵測率/誤報率/延遲）與 Grafana 可視化尚未做。
- **ICMP 偵測**：`anomaly_watch.py` 目前只計 echo request，未涵蓋其他 ICMP flood 類型。
- **SSH 爆破**：偵測鏈已用合成 log 驗證；真實 sshd 目標節點尚未建（要 live demo 需在 Docker 目標裝 sshd）。
- **架構**：控制平面單點（單一 Faucet 容器，fail-secure 會全斷）、所有角色擠同一主機——屬模擬限制，論文據實說明即可。

---

## 六、後續規劃（Plan C — 論文級攻防改進，有依賴關係）

```
階段0 地基 ──→ 階段1 偵測 ──→ 階段2 回應 ──→ 階段3 評估(論文結果章)
```

- **階段 0 — 地基（先做，其餘都依賴）**
  - 統一設定：門檻/介面/埠/dp_id 收斂到單一設定來源（建議 `platform-params.json` 加 `security` 區塊），偵測器與封鎖腳本都從那讀 → 實驗可重現、可參數掃描。
  - 稽核回寫：`event_queue.jsonl` 之外補結構化稽核（封了誰/何時/何時解除/真誤報標記）→ 之後才算得出評估指標。
- **階段 1 — 自適應偵測**：固定門檻 → 滾動基線（EWMA + 標準差動態門檻）；重寫 `anomaly_watch.py` / `s1_guard_watch.sh` 計數核心。驗收：能擋 `--rand-source` flood 與 Slowloris。
- **階段 2 — 分級回應 + SDN 原生緩解**：drop 之外加「OVS meter 限速 → 導向 honeypot → 封鎖」階梯，攻擊類型對應回應等級；把 `reload_controller2.sh` 的 OpenFlow meter 整合進自動流程（偵測到就程式化下 meter）。依賴階段 0 稽核。
- **階段 3 — 量化評估（論文結果章，這裡才上 Grafana）**：指標 exporter + Prometheus/Grafana、攻擊 ground-truth 標記。產出：偵測率、誤報率、偵測延遲、攻擊前中後服務可用性。週期性可用性探測已由 `impact_probe.sh` 完成，Grafana 直接吃其 CSV。
- **（低優先）自動化測試**：把手動「啟環境→攻擊→查事件→查 flow」包成 headless 冒煙測試，日後一鍵回歸。

> 註：ban 規則 in_port 不一致、自動/人工回應界線兩項架構缺失已於 2026-11-14 修正完成。
