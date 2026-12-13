import os
import sys
import requests
import subprocess
import datetime
import threading
import queue
import time
import re
import signal
from flask import Flask, request, jsonify
from dotenv import load_dotenv

# ==========================================
# --- 常數與路徑配置 (請根據實際路徑調整) ---
# ==========================================

BASE_DIR        = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # .../ChatSDN
AGENT_DIR       = os.path.join(BASE_DIR, "agent")
load_dotenv(os.path.join(AGENT_DIR, ".env"))
LOG_FILE        = os.path.join(BASE_DIR, "scripts/logs/webhook.log")
BAN_SCRIPT      = os.path.join(BASE_DIR, "scripts/ban_handler.sh")
AGENT_PIDFILE   = os.path.join(BASE_DIR, "scripts/run/agent.pid")

# -u：關閉 stdout 緩衝，否則 pipe 模式下 agent 的回覆要等程序結束才讀得到
AGENT_CMD       = [sys.executable, "-u", "agent.py"]
AGENT_TIMEOUT   = 180   # 秒；等待 agent 回覆的上限

BOT_TOKEN       = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID         = os.getenv("TELEGRAM_CHAT_ID", "")
WEBHOOK_SECRET  = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
BASE_URL        = f"https://api.telegram.org/bot{BOT_TOKEN}"
IPV4_RE         = re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$")

# ==========================================
# --- 全域變數與同步物件 ---
# ==========================================
AGENT_PROC      = None                # 儲存 subprocess.Popen 物件
AGENT_OUT_Q     = None                # 儲存 stdout 的訊息佇列
AGENT_LOCK      = threading.Lock()    # 保護 stdin 寫入，避免競爭
AGENT_READER_T  = None                # stdout 讀取執行緒

app = Flask(__name__)

# ==========================================
# ---------- 工具函式 (Utilities) ----------
# ==========================================

def log(msg: str):
    """寫入 webhook.log。不再 print：webhook_server.sh 已把 stdout 導到同一個檔案，print 會造成每行重複。"""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")

def tg_send_text(chat_id, text):
    """發送 Telegram 文字訊息。"""
    if not BOT_TOKEN:
        log("[WARN] TELEGRAM_BOT_TOKEN not set; skip sendMessage")
        return
    try:
        requests.post(
            f"{BASE_URL}/sendMessage", 
            data={"chat_id": chat_id, "text": text}, 
            timeout=10
        )
    except Exception as e:
        log(f"[ERROR] sendMessage: {e}")

def tg_answer_callback(callback_id, text, show_alert=False):
    """回應 Telegram Inline Button 的回呼 (Callback)。"""
    if not BOT_TOKEN:
        log("[WARN] TELEGRAM_BOT_TOKEN not set; skip answerCallbackQuery")
        return
    try:
        requests.post(
            f"{BASE_URL}/answerCallbackQuery",
            data={
                "callback_query_id": callback_id,
                "text": text,
                "show_alert": "true" if show_alert else "false",
            },
            timeout=10,
        )
    except Exception as e:
        log(f"[ERROR] answerCallbackQuery: {e}")

def is_pid_alive(pid: int) -> bool:
    """檢查指定 PID 是否仍在運行。"""
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False

# ==========================================
# ---------- Agent 常駐管理邏輯 ----------
# ==========================================

def _reader_thread(stdout_pipe, out_q: "queue.Queue[str]"):
    """持續從管道讀取 Agent 輸出，並存入執行緒安全的 Queue。"""
    try:
        for line in stdout_pipe:
            line = line.rstrip("\n")
            out_q.put(line)
    except Exception as e:
        log(f"[AGENT] reader_thread exception: {e}")

def agent_running():
    """檢查 Agent 行程狀態。"""
    global AGENT_PROC
    if AGENT_PROC is None:
        return False, None
    if AGENT_PROC.poll() is None:
        return True, AGENT_PROC.pid
    return False, None

def agent_start():
    """啟動常駐 Agent，若已啟動則返回現有 PID。"""
    global AGENT_PROC, AGENT_OUT_Q, AGENT_READER_T
    running, pid = agent_running()
    if running:
        return True, pid

    try:
        proc = subprocess.Popen(
            AGENT_CMD,
            cwd=AGENT_DIR,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1  # 行緩衝
        )
        AGENT_PROC = proc
        AGENT_OUT_Q = queue.Queue()
        
        # 啟動背景讀取執行緒
        AGENT_READER_T = threading.Thread(
            target=_reader_thread, 
            args=(proc.stdout, AGENT_OUT_Q), 
            daemon=True
        )
        AGENT_READER_T.start()

        # 寫入 PID 檔案
        try:
            os.makedirs(os.path.dirname(AGENT_PIDFILE), exist_ok=True)
            with open(AGENT_PIDFILE, "w") as f:
                f.write(str(proc.pid))
        except Exception as e:
            log(f"[AGENT] write pidfile error: {e}")

        log(f"[AGENT] started pid={proc.pid}")
        return True, proc.pid
    except Exception as e:
        log(f"[AGENT] start error: {e}")
        return False, None

def agent_stop():
    """優雅停止常駐 Agent。"""
    global AGENT_PROC, AGENT_OUT_Q, AGENT_READER_T
    errs = []
    if AGENT_PROC and AGENT_PROC.poll() is None:
        try:
            AGENT_PROC.terminate()
            try:
                AGENT_PROC.wait(timeout=5)
            except subprocess.TimeoutExpired:
                AGENT_PROC.kill()
        except Exception as e:
            errs.append(f"terminate: {e}")
    
    AGENT_PROC = None
    AGENT_READER_T = None
    AGENT_OUT_Q = None
    
    try:
        if os.path.exists(AGENT_PIDFILE):
            os.remove(AGENT_PIDFILE)
    except Exception as e:
        errs.append(f"rm pidfile: {e}")
    
    return (len(errs) == 0), "; ".join(errs) if errs else None

def agent_do(text: str, timeout_sec: float = AGENT_TIMEOUT):
    """送出一句話給 agent，等待 [REPLY_BEGIN] ... [REPLY_END] 之間的回覆（agent.py 非 TTY 模式的輸出格式）。"""
    running, pid = agent_running()
    if not running:
        return False, "Agent 未啟動，請先 /cm start"
    if not AGENT_PROC or not AGENT_PROC.stdin:
        return False, "Agent stdin 無效"

    # 同一時間只處理一個請求，避免兩個請求的回覆交錯
    with AGENT_LOCK:
        # 丟棄上一輪殘留的輸出（例如逾時後才到的回覆）
        while AGENT_OUT_Q is not None and not AGENT_OUT_Q.empty():
            AGENT_OUT_Q.get_nowait()
        try:
            AGENT_PROC.stdin.write(text.replace("\n", " ") + "\n")
            AGENT_PROC.stdin.flush()
        except Exception as e:
            return False, f"寫入 agent 失敗：{e}"

        reply, inside, deadline = [], False, time.time() + timeout_sec
        while time.time() < deadline:
            if AGENT_PROC.poll() is not None:
                return False, "Agent 已結束，請 /cm restart"
            try:
                ln = AGENT_OUT_Q.get(timeout=0.5)
            except queue.Empty:
                continue
            if ln == "[REPLY_BEGIN]":
                inside, reply = True, []
            elif ln == "[REPLY_END]":
                return True, "\n".join(reply).strip() or "（agent 無文字回覆）"
            elif inside:
                reply.append(ln)
            elif ln.strip():
                log(f"[AGENT] {ln}")   # 工具呼叫等過程訊息只記錄到 log
        return False, f"等待 agent 回覆逾時（{timeout_sec}s）"


def _agent_do_async(chat_id, text):
    """在背景執行 agent_do，完成後再把結果傳回 Telegram。
    webhook 必須立刻回 200，否則 Telegram 逾時後會重送同一則訊息。"""
    def _job():
        ok, msg_out = agent_do(text)
        tg_send_text(chat_id, msg_out if ok else f"⚠️ {msg_out}")
    threading.Thread(target=_job, daemon=True).start()

# ==========================================
# ---------- Webhook 路由與處理 ----------
# ==========================================

@app.route("/telegram", methods=["POST"])
@app.route("/telegram_<path:subpath>", methods=["POST"])
def telegram_webhook(subpath=None):
    # 驗證請求確實來自 Telegram（setup_webhook 有設定 secret_token 時）
    if WEBHOOK_SECRET and request.headers.get("X-Telegram-Bot-Api-Secret-Token") != WEBHOOK_SECRET:
        log("[SECURITY] reject request: bad or missing secret token")
        return jsonify(ok=False), 403

    data = request.get_json(silent=True) or {}
    log(f"Received Webhook: {data}")

    # 只接受設定好的 chat；其他人傳給 bot 的訊息/按鈕一律忽略
    src_chat = (data.get("callback_query", {}).get("message", {}).get("chat", {}).get("id")
                or data.get("message", {}).get("chat", {}).get("id"))
    if not CHAT_ID or str(src_chat) != str(CHAT_ID):
        log(f"[SECURITY] ignore update from unauthorized chat: {src_chat}")
        return jsonify(ok=True)

    # 1) 處理 Inline Button (回調)
    callback = data.get("callback_query")
    if callback:
        callback_id = callback.get("id")
        chat_id     = callback.get("message", {}).get("chat", {}).get("id")
        action      = callback.get("data", "")

        if action.startswith("ban_"):
            ip = action.replace("ban_", "", 1)
            if not IPV4_RE.match(ip):
                tg_answer_callback(callback_id, f"❌ Invalid IP: {ip}", show_alert=True)
                return jsonify(ok=True)
            log(f"Trigger ban_handler.sh for {ip}")
            # 同步執行並驗證結果，讓決策回饋明確（不再射後不理）
            try:
                r = subprocess.run(["bash", BAN_SCRIPT, ip], capture_output=True, text=True, timeout=15)
                out = (r.stdout + r.stderr).strip()
                ban_ok = (r.returncode == 0 and "❌" not in out)
            except Exception as e:
                log(f"[ERROR] ban_handler invoke: {e}")
                tg_answer_callback(callback_id, f"❌ 封鎖失敗：{e}", show_alert=True)
                return jsonify(ok=True)

            if ban_ok:
                tg_answer_callback(callback_id, f"✅ 已封鎖 {ip}", show_alert=False)
                tg_send_text(chat_id,
                             f"🔒 已封鎖來源 {ip}\n"
                             f"→ 已在 s1 下 OpenFlow drop 規則（預設 60 秒自動解除）\n"
                             f"→ 該來源後續流量會被丟棄")
            else:
                log(f"[WARN] ban not effective for {ip}: {out}")
                tg_answer_callback(callback_id, "❌ 封鎖未生效", show_alert=True)
                tg_send_text(chat_id, f"⚠️ 封鎖 {ip} 未成功：\n{out[-300:] if out else '(無輸出)'}")
            return jsonify(ok=True)

        elif action.startswith("ignore_"):
            ip = action.replace("ignore_", "", 1)
            tg_answer_callback(callback_id, "☑️ 已忽略", show_alert=False)
            tg_send_text(chat_id, f"➡️ 已忽略來源 {ip}（未封鎖，流量照常）")
            return jsonify(ok=True)

        tg_answer_callback(callback_id, "⚠️ Unknown operation", show_alert=False)
        return jsonify(ok=True)

    # 2) 處理 /cm 管理指令
    msg     = data.get("message", {})
    text    = (msg.get("text") or "").strip()
    chat_id = msg.get("chat", {}).get("id")

    if text.startswith("/cm"):
        parts  = text.split(" ", 2)
        subcmd = parts[1] if len(parts) >= 2 else ""
        argstr = parts[2] if len(parts) >= 3 else ""

        log(f"/cm subcmd={subcmd!r} argstr={argstr!r}")

        if subcmd == "start":
            ok, pid = agent_start()
            tg_send_text(chat_id, f"✅ Agent has started.（PID: {pid}）" if ok else "❌ Agent failed to start.")
        
        elif subcmd == "stop":
            ok, err = agent_stop()
            tg_send_text(chat_id, "🛑 Agent has stopped." if ok else f"❌ stopped error：{err or 'unknown'}")
        
        elif subcmd == "restart":
            agent_stop()
            ok, pid = agent_start()
            tg_send_text(chat_id, f"🔁 Agent has restarted.（PID: {pid}）" if ok else "❌ restarted error")
        
        elif subcmd == "status":
            running, pid = agent_running()
            if running:
                tg_send_text(chat_id, f"🟢 Agent is running.（PID: {pid}）")
            else:
                tg_send_text(chat_id, "🔴 Agent is not started.")
        
        elif subcmd == "do":
            if not argstr:
                tg_send_text(chat_id, "用法：/cm do <你要對 agent 說的話>")
            else:
                tg_send_text(chat_id, "⏳ 已交給 agent 處理…")
                _agent_do_async(chat_id, argstr)
        
        else:
            tg_send_text(chat_id, "可用指令：/cm start | stop | restart | status | do <訊息>")
        
        return jsonify(ok=True)

    return jsonify(ok=True)

# ==========================================
# ---------- 行程結束與優雅退出 ----------
# ==========================================

def _graceful_exit(signum, frame):
    """當接收到中斷訊號時，確保關閉 Agent 再離開。"""
    log(f"[WEBHOOK] received signal {signum}, exiting...")
    try:
        agent_stop()
    except Exception:
        pass
    sys.exit(0)

signal.signal(signal.SIGTERM, _graceful_exit)
signal.signal(signal.SIGINT, _graceful_exit)

if __name__ == "__main__":
    # 啟動時的一些檢查
    log("== Webhook Server Initialization ==")
    log(f"LOG_FILE: {LOG_FILE}")
    
    # 啟動 Flask 伺服器
    app.run(host="0.0.0.0", port=8081)