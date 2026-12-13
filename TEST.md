# ChatSDN 手動全套測試流程

涵蓋：Network skills、監控偵測（7 種攻擊）、回應封鎖、Telegram 告警與按鈕閉環。
需要 3 個終端機。Agent 使用 Gemini，額度不足時改 `agent/.env` 的 `AGENT_MODEL`。

---

## 0. 啟動

**終端 1 — 模擬環境**（會開 qterminal + MiniEdit GUI）
```bash
cd ~/Desktop/ChatSDN
sudo ~/Desktop/myenv/bin/python3 Platform.py
# 等出現 [Faucet] Controller 容器已啟動，且 GUI 拓樸圖跳出
```

**終端 2 — Agent**
```bash
cd ~/Desktop/ChatSDN/agent
~/Desktop/myenv/bin/python3 agent.py
```

**終端 3 — 發動攻擊用**（可用 Platform 開的 qterminal，或另開一個 shell）

> 啟動時若看到 `CryptographyDeprecationWarning (TripleDES)` 與 `Unable to contact the remote controller at 127.0.0.1:6653`，皆為**正常無害**：前者是相依套件的棄用警告，後者是 Faucet 容器尚未起完的短暫狀態，稍後會自動連上。

---

## 1. Network skills（在終端 2 對 Agent 說）

```
目前拓樸有哪些節點？
h1 的 IP 是多少？
h1 能 ping 到 HTTP 嗎？              ← 跨網段，順帶驗證路由
新增 h9 接到 s2，IP 設 192.168.10.9/24
建立 LAMP stack：web1 192.168.20.10、db1 192.168.20.101
```
**預期**：各步驟回報成功；LAMP 完成後 web 在 `http://192.168.20.10:80/login.php`。

---

## 2. 啟動監控 + Telegram（對 Agent 說）

```
啟動所有攻擊偵測器和告警服務
啟動 ngrok，開 webhook server，並設定 telegram webhook
```
**預期**：5 個偵測器 + alert service 啟動；ngrok 取得 https URL；webhook 註冊成功。

> 若 agent 沒一次到位，可逐項講：
> 「啟動 SYN 偵測」「啟動 anomaly 偵測」「啟動 SQLi IPS」「啟動 ARP 偵測」「啟動 SSH 爆破偵測」「啟動告警服務」。

---

## 3. 發動攻擊（終端 3）

**一鍵複合攻擊**（SYN flood → SSH 爆破 → SQL injection）：
```bash
cd ~/Desktop/ChatSDN
bash scripts/attack/combo_attack.sh h1 192.168.20.10 192.168.20.10
```

**新增攻擊逐個跑**：
```bash
bash scripts/attack/flood.sh      h1 192.168.20.10 icmp 6        # ICMP flood
bash scripts/attack/flood.sh      h1 192.168.20.10 udp 6 53      # UDP flood
bash scripts/attack/port_scan.sh  h1 192.168.20.10 1-120         # Port scan
mx h1 ~/Desktop/myenv/bin/python3 scripts/attack/arp_spoof.py 192.168.10.11 192.168.10.1 4   # ARP spoof
```

> 7 種攻擊：SYN flood / SSH 爆破 / SQLi（以上 combo 內含）＋ ICMP flood / UDP flood / Port scan / ARP spoof。
> SSH 真實爆破需目標有 sshd；若無，`ssh_log_watch` 以合成 log 驗證過即可。
> SQLi 會「自動封鎖整個來源 IP」，所以 combo 把它放最後，避免擋掉後續同源攻擊。

---

## 4. 驗證

**對 Agent**：
```
現在偵測到哪些攻擊？
```
→ 應列出各 attack_type（syn_flood / icmp_flood / udp_flood / port_scan / arp_spoof / ssh_brute / sqli）。

**看 Telegram**：應收到各攻擊的告警訊息
- SQLi 標「🔴 已自動封鎖 (high-risk)」
- 其餘標「🟡 待確認」，帶 **Blockade / Ignore** 按鈕

**按一則告警的 Blockade 鈕** → 應回「✅ Blocked …」並收到「🔒 Blocked IP：…」。

**驗證封鎖已下到交換機**（終端 3）：
```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep drop
```
→ 應看到對應來源的 `actions=drop` 流表。

---

## 4.5 Telegram 遠端操作 Agent（`/cm` 指令）

webhook server 除了接 Ban/Ignore 按鈕，也接 `/cm` 指令——讓你**直接在 Telegram 對話框遠端驅動 Agent 問答與執行**（跟終端 2 的 Agent 同能力：查詢、建 LAMP、改節點等）。
前提：§2 的 ngrok + webhook + setup_webhook 已完成。

在 **Telegram 對話框**輸入：
```
/cm start                                         # 啟動遠端 Agent（webhook 會另開一個 agent 行程）
/cm status                                        # 查看是否在跑
/cm do 目前拓樸有哪些節點？                         # ← 問答
/cm do h1 的 IP 是多少？
/cm do 建立 LAMP stack：web1 192.168.20.10、db1 192.168.20.101   # ← 執行(建服務)
/cm do 新增 h9 接到 s2，IP 設 192.168.10.9/24      # ← 執行(改拓樸)
/cm do 現在偵測到哪些攻擊？                          # ← 查監控
/cm stop                                          # 停止遠端 Agent
```
**預期**：`/cm do …` 會先回「⏳ 已交給 agent 處理…」，稍後回傳 Agent 的結果（最長等 180 秒）。

> 說明：
> - `/cm start` 啟動的是 **webhook 另外 spawn 的 Agent 行程**，與終端 2 的 Agent 互相獨立（兩者都連同一組 MCP / REST，操作同一個網路環境）。只用 Telegram 操作時，終端 2 可以不開。
> - `/cm do` 會呼叫 Gemini，額度不足時同樣受影響。
> - 只有 `.env` 裡 `TELEGRAM_CHAT_ID` 指定的對話能下指令（其他人傳來的會被忽略）。

---

## 5. 收尾

**對 Agent**：
```
停止所有偵測器
停止 webhook 和 ngrok
```
（若有用 `/cm start`，先在 Telegram 傳 `/cm stop` 關掉遠端 Agent 行程。）

**終端 1**：關掉 MiniEdit GUI 視窗（或 Ctrl-C）即關閉整個環境。

**確認無殘留**（終端 3）：
```bash
sudo ovs-vsctl list-br              # 應為空
docker ps --format '{{.Names}}'     # 不應有 faucet / mn.* 容器
```

---

## 附錄：不經 Agent 的直接驗證（選用）

若 Gemini 額度用盡或想手動確認，可用 `mx` / `ovs-ofctl` / `curl` 直接操作：
```bash
mx h1 ip route                                         # 看節點路由
mx h1 ping -c3 192.168.20.100                          # 跨網段連通
mx client_ext curl -s -D - http://192.168.20.10/       # 外部 → 內網 LAMP (HTTP 200)
sudo ovs-ofctl -O OpenFlow13 dump-flows s1             # 看流表 / drop 規則
sudo ovs-vsctl --columns=is_connected list controller  # Faucet 連線狀態 (true)
cat scripts/logs/event_queue.jsonl                     # 偵測事件
tail scripts/logs/alert_worker.log                     # 告警送出紀錄
```
