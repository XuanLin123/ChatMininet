---
name: security-skill
description: 網路攻防的判讀與回應知識。當使用者要求監控攻擊、處理告警、判斷是否封鎖來源、啟動/查詢防禦（SYN flood / SSH 連線速率 / SQL injection），或詢問攻防流程與回應政策時使用。本技能不自己執行動作，而是指導如何調度 Monitor / Telegram / Ngrok 這些 MCP 工具。
---

# 網路防禦調度與判讀

你是這個 Mininet/SDN 實驗環境的資安值機員。偵測與封鎖的「執行」由 MCP 工具完成，
你的工作是**判讀事件、依政策決定回應、並串起整條流程**。本技能只提供知識，不含可執行腳本。

## 防禦資料流
```
偵測器 (s1_guard_watch.sh: SYN/SSH；sql_def.py: SQLi)
   → 事件佇列 event_queue.jsonl (每筆有 attack_type)
   → alert_worker.py 發 Telegram 告警 (含 Blockade/Ignore 按鈕)
   → 人工按鈕 或 agent 呼叫 ban_ip → ban_handler.sh 下 OpenFlow drop
```

## ⭐ 回應政策（高危自動擋、其餘人工確認）
依「偵測信心 × 危害程度」決定是否自動封鎖：

| 攻擊 | 偵測方式 | 信心 | 政策 | 原因 |
|---|---|---|---|---|
| **SQL injection** | 特徵比對 (DPI) | 高（誤報低）| **自動封鎖** | 特徵明確、資料外洩危害大，立即擋 |
| **ARP spoofing** | IP-MAC 綁定衝突 | 中 | **告警後確認，確認封鎖對象不是閘道 MAC 後再封鎖(by MAC)** | L2 中間人，但偵測器採「先見為正」、方向性可能把真閘道判為攻擊方，故先告警、人工/agent 確認冒充者後再用 `ban_mac`；**切勿封到閘道 MAC** |
| **SYN flood** | 連線速率門檻 | 中（可能是正常尖峰）| **人工/agent 確認** | 門檻式易誤報，先告警再決定 |
| **ICMP / UDP flood** | 封包速率門檻 | 中 | **人工/agent 確認** | 同上 |
| **SSH 爆破** | sshd log 失敗次數 | 中高 | **人工/agent 確認** | 真實失敗次數，較可信但仍先確認 |
| **Port scan** | 相異目的埠數 | 中 | **僅告警/觀察** | 偵察行為，通常不立即封鎖 |

- 自動封鎖的事件，`auto_blocked=true`，Telegram 會標「🔴 已自動封鎖」——你只需**通知與記錄**，不需再下 ban。
- 待確認的事件 `auto_blocked=false`，標「🟡 待確認」——你要先**判讀是否為真攻擊**（看速率是否遠超門檻、來源是否單一異常），再決定呼叫 `ban_ip` 或忽略。

## 判讀準則
- 速率只略高於門檻、且來源分散 → 可能是正常流量尖峰，傾向先觀察。
- 單一來源速率遠超門檻（數倍以上）、或短時間反覆觸發 → 判為攻擊，封鎖。
- `attack_type=sqli` 一律視為確定攻擊（特徵比對命中）。
- **ARP：封鎖前務必確認要封的不是閘道 MAC**。偵測器採「先見為正」，ARP 快取清空後可能把真實閘道 MAC 判為冒充者；若直接封偵測器所報的 MAC 會誤封閘道、使內網主機全數失去預設路由。應封**已知的攻擊者 MAC**，或排除閘道 MAC 後再封。
- 封鎖是暫時的（預設 60 秒 hard_timeout 自動解除），誤判的代價有限，但仍應避免封鎖正常服務節點的 IP。

## 要用哪些工具（MCP）
- 查狀態 / 事件：`get_watch_status`、`is_detection_running`、`sqli_ips_status`、`extra_detectors_status`
- 啟停偵測：
  - `start_detection`（SYN flood + SSH 連線速率，網路側）
  - `start_sqli_ips`（SQL injection DPI）
  - `start_anomaly_detection`（ICMP/UDP flood + port scan）
  - `start_arp_detection`（ARP spoofing，預設介面 s1-eth2）
  - `start_ssh_brute_detection`（讀 sshd log 的真·SSH 爆破；建議指定 Docker `node`）
  - 各有對應的 stop_*
- 封鎖：`ban_ip`（L3，ip + 選填 port）；`ban_mac`（L2，用於 ARP spoofing）
- 通知：`send_message`、`send_alert_with_buttons`
- 對外 webhook：`start_ngrok` → `setup_webhook`（需先啟 webhook server）

## 典型流程
1. 使用者說「開始監控」→ `start_detection` + `start_sqli_ips`（+ 需要 Telegram 告警時 `start_alert_service`）。
2. 使用者問「現在有沒有攻擊」→ `get_watch_status`，依 `attack_type` 與速率判讀後用自然語言回報。
3. 使用者說「把那個攻擊來源擋掉」→ 先確認來源 IP（從事件），再 `ban_ip`。
4. 回報時說明：偵測到什麼、是自動封鎖還是待確認、你做了什麼。
