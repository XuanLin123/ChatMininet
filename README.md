# ChatMininet

以**大型語言模型(LLM)**驅動的 SDN 網路攻防實驗平台。在 Mininet / Containernet 建立的虛擬網路上,
搭配 Faucet(OpenFlow 1.3)控制器,整合**攻擊腳本**、**即時異常偵測器**、**自動化封鎖**,
並由一個可對話的 **Agent**(支援 Claude / Gemini)透過工具操作網路、查看偵測事件並下達處置;
同時提供 **Telegram** 告警推播與遠端指令的閉環。

> 本專案以開源專案 **ChatSDN** 為基礎延伸,新增攻防演練、偵測/封鎖、量化實驗框架與 Telegram 整合。

---

## 功能概觀

- **虛擬網路平台** — Mininet / Containernet 建網,Faucet 作為 SDN 控制器(OpenFlow 1.3)。
- **影像轉拓樸** — 以 LLM 將網路拓樸圖轉成可部署的 JSON(`AItools/ImgToJson.py`)。
- **攻擊工具箱** — SYN flood、ICMP/UDP flood、埠掃描、ARP 欺騙、SQL 注入、SSH 爆破等。
- **即時偵測器** — 針對上述攻擊的獨立偵測器,偵測到即寫入事件佇列。
- **自動化防禦** — 透過 `ovs-ofctl` 下發 drop 流表封鎖來源(分級回應:高危自動封鎖、其餘可人工確認)。
- **對話式 Agent** — Claude / Gemini 擇一,透過 skills 與 MCP 工具操作網路、查詢與處置。
- **Telegram 閉環** — 告警推播 + Inline 按鈕 / `/cm` 指令遠端處置(經 ngrok 對外)。
- **量化實驗框架** — headless 常駐、偵測成效/服務可用性/功能驗證的自動化腳本與圖表產生。

---

## 目錄結構

```
Platform.py              平台進入點(建網 + 視覺化)
Platform-Data/           拓樸與平台參數(topo.json / platform-params.json 等)
Network/                 建網與 REST API、MiniEdit 視覺化、AWS 模組
AItools/                 影像轉拓樸(LLM)
agent/
  agent.py               對話式 Agent 進入點
  skills/                network-skill(網路操作)、security-skill(攻防)
  MCPserver/             Monitor / Telegram / Ngrok MCP 工具
  .env.example           環境變數範本(複製成 .env 填入)
scripts/
  attack/                攻擊腳本(syn_flood / flood / port_scan / arp_spoof / sql_atk / ssh_brute …)
  monitor/               偵測器(s1_guard_watch / anomaly_watch / sql_def / arp_watch / ssh_log_watch)
                         + alert_worker.py(告警推播)
  ban_handler.sh         封鎖處置(下發 OVS drop 流表)
  webhook_server.py/.sh  Telegram webhook 伺服器
experiments/             量化實驗框架(headless 建網、各實驗腳本、聚合與繪圖)
  monitoring/            Prometheus + Grafana 監控與展示腳本
  ssh_container/         SSH 容器目標實驗
security_simulation_plan.md  攻防演練與防禦架構說明
TEST.md                  手動全套測試流程
```

---

## 環境需求

- Linux(開發環境為 Ubuntu 20.04)、**Python 3.12+**(部分模組使用 3.12 的 f-string 語法)
- Mininet / Containernet、Open vSwitch
- Docker(Faucet 控制器、Containernet 容器節點)
- 攻防工具:`hping3`、`nmap`、`sshpass`(SSH 爆破實驗)
- Python 套件:見各模組 import(ADK Agent、matplotlib 等)

建議在 Python 虛擬環境中執行(多數需 `sudo`,請用 `sudo -E` 保留環境變數)。

---

## 設定

1. **建立 `.env`**(Agent / Telegram / ngrok 用):

   ```bash
   cp agent/.env.example agent/.env
   # 編輯 agent/.env,填入自己的金鑰(詳見檔內註解)
   ```

   至少需要一組 LLM 金鑰(`ANTHROPIC_API_KEY` 或 `GEMINI_API_KEY`)。
   Telegram / ngrok 相關變數僅在使用遠端告警閉環時需要。

   > ⚠️ `agent/.env` 已被 `.gitignore`,**請勿提交任何真實金鑰**。

2. **平台參數**(選用,舊版 LLM 設定):`Platform-Data/platform-params.json` 可填 LLM 金鑰與模型名。
   若不使用影像轉拓樸,可註解 `Platform.py` 中對應的圖像轉換步驟以略過。

---

## 執行

### 1. 啟動平台

```bash
sudo -E python3 Platform.py
```

### 2. 使用 Agent 操作

```bash
cd agent
python3 agent.py
```

Agent 會同時載入 `skills/`(網路操作)與 `MCPserver/`(Monitor / Telegram / Ngrok)工具。
優先序:填了 `ANTHROPIC_API_KEY` → Claude;否則 `GEMINI_API_KEY` → Gemini。

### 3. 攻防演練(手動)

完整的「啟動偵測器 → 發動攻擊 → 驗證偵測 → 封鎖」流程見 [`TEST.md`](TEST.md)
與 [`security_simulation_plan.md`](security_simulation_plan.md)。攻擊腳本於節點命名空間內執行,例如:

```bash
mx h1 python3 scripts/attack/arp_spoof.py 192.168.10.11 192.168.10.1 4
```

### 4. 量化實驗(headless)

不需 GUI,適合批次重跑並保存原始資料:

```bash
sudo -E python3 experiments/run_headless.py      # 建網並常駐,印出 [READY]
# 另開終端執行各實驗腳本,例如:
python3 experiments/exp1_detection.py <attack> <mode> <trials>
```

> 實驗腳本預設以**當前直譯器**(`sys.executable`)執行節點內 Python,可用環境變數 `EXP_PY` 覆寫。

---

## Telegram 遠端閉環(選用)

1. 於 `agent/.env` 填入 `TELEGRAM_BOT_TOKEN`、`TELEGRAM_CHAT_ID`、`TELEGRAM_WEBHOOK_SECRET`、`NGROK_AUTH_TOKEN`。
2. 啟動 webhook 伺服器:`bash scripts/webhook_server.sh`(可用 `PYTHON` 環境變數指定直譯器)。
3. 以 ngrok 對外,並向 Telegram `setWebhook`(帶 `secret_token` = `TELEGRAM_WEBHOOK_SECRET`)。
4. `alert_worker.py` 監看事件佇列並推播告警;高危事件自動封鎖只通知,其餘附 Blockade / Ignore 按鈕;
   亦支援 `/cm start|do|stop` 指令驅動 Agent。

webhook 伺服器會驗證 `X-Telegram-Bot-Api-Secret-Token` 標頭並過濾 chat id,僅接受授權來源。

---

## 安全須知

- **切勿提交機密**:`agent/.env`、`scripts/logs/`、`scripts/run/` 已列入 `.gitignore`。
- 本平台僅供**授權環境下的教學與研究**(本機虛擬網路、CTF、滲透測試演練)使用。
- 使用 ngrok 對外暴露 webhook 時,務必設定 `secret_token` 並限制 chat id,避免未授權存取。

---

## 致謝

本專案以 **ChatSDN** 為基礎進行延伸開發。
