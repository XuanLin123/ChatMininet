#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Telegram_server.py - MCP tools for the Telegram bot (alerts + webhook control).

Tools (all return a JSON string):
 - send_message(message)
 - send_alert_with_buttons(message, buttons_json)
 - delete_message(message_id)
 - reply_to_callback(callback_id, text)
 - setup_webhook(public_url, path)
 - get_webhook_info()
 - delete_webhook()
 - start_webhook_server() / stop_webhook_server() / webhook_server_status()
"""
import json
import os
import subprocess

import requests
from mcp.server.fastmcp import FastMCP

from mcp_common import RUN_DIR, SCRIPTS_DIR, err, is_pid_alive, ok, read_pid, remove_file, terminate

BOT_TOKEN      = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID        = os.getenv("TELEGRAM_CHAT_ID", "")
WEBHOOK_SECRET = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
BASE_URL       = f"https://api.telegram.org/bot{BOT_TOKEN}"

WEBHOOK_SCRIPT  = SCRIPTS_DIR / "webhook_server.sh"
WEBHOOK_PIDFILE = RUN_DIR / "webhook_server.pid"   # written by webhook_server.sh
WEBHOOK_PORT    = 8081

mcp = FastMCP("adk_mcp_Telegram", log_level="WARNING")  # INFO log 會洗版 agent 終端機


# -------------------- Helpers --------------------
def _scrub(text) -> str:
    """Never leak the bot token (requests errors include the full URL)."""
    text = str(text)
    return text.replace(BOT_TOKEN, "<TOKEN>") if BOT_TOKEN else text


def _bot_not_ready():
    if not BOT_TOKEN:
        return "TELEGRAM_BOT_TOKEN is not set in agent/.env"
    if not CHAT_ID:
        return "TELEGRAM_CHAT_ID is not set in agent/.env"
    return None


def _call(method: str, payload=None, http="post") -> dict:
    try:
        if http == "get":
            r = requests.get(f"{BASE_URL}/{method}", params=payload or {}, timeout=10)
        else:
            r = requests.post(f"{BASE_URL}/{method}", json=payload or {}, timeout=15)
        data = r.json()
    except requests.RequestException as e:
        return {"ok": False, "error": _scrub(e)}
    except ValueError:
        return {"ok": False, "error": f"non-JSON response (HTTP {r.status_code})"}
    if not data.get("ok"):
        return {"ok": False, "error": data.get("description", "Telegram API error"), "error_code": data.get("error_code")}
    return data


# -------------------- Messages --------------------
@mcp.tool("send_message")
def send_message(message: str) -> str:
    """Send a plain text message to the configured Telegram chat."""
    if e := _bot_not_ready():
        return err(e)
    resp = _call("sendMessage", {"chat_id": CHAT_ID, "text": message})
    if not resp["ok"]:
        return err("sendMessage failed", detail=resp)
    return ok(message_id=resp["result"]["message_id"])


@mcp.tool("send_alert_with_buttons")
def send_alert_with_buttons(message: str, buttons_json: str) -> str:
    """Send an alert with one row of inline buttons.
    buttons_json: JSON list, e.g. '[{"text": "Ban 10.0.0.5", "callback_data": "ban_10.0.0.5"},
                                    {"text": "Ignore", "callback_data": "ignore_10.0.0.5"}]'
    The webhook server handles callback_data "ban_<ip>" (blocks the IP on s1) and "ignore_<ip>".
    callback_data must be at most 64 bytes."""
    if e := _bot_not_ready():
        return err(e)
    try:
        buttons = json.loads(buttons_json)
    except json.JSONDecodeError as e:
        return err(f"buttons_json is not valid JSON: {e}")
    if isinstance(buttons, dict):
        buttons = [buttons]
    if not isinstance(buttons, list) or not all(isinstance(b, dict) and "text" in b for b in buttons):
        return err('buttons_json must be a list of {"text": ..., "callback_data": ...} objects')
    too_long = [b.get("callback_data") for b in buttons if len(str(b.get("callback_data", "")).encode()) > 64]
    if too_long:
        return err("callback_data longer than 64 bytes", values=too_long)

    resp = _call("sendMessage", {"chat_id": CHAT_ID, "text": message,
                                 "reply_markup": {"inline_keyboard": [buttons]}})
    if not resp["ok"]:
        return err("sendMessage with buttons failed", detail=resp)
    return ok(message_id=resp["result"]["message_id"])


@mcp.tool("delete_message")
def delete_message(message_id: int) -> str:
    """Delete a message previously sent by the bot in the configured chat."""
    if e := _bot_not_ready():
        return err(e)
    resp = _call("deleteMessage", {"chat_id": CHAT_ID, "message_id": message_id})
    return ok() if resp["ok"] else err("deleteMessage failed", detail=resp)


@mcp.tool("reply_to_callback")
def reply_to_callback(callback_id: str, text: str = "已處理") -> str:
    """Answer an inline-button callback query (shows a short toast in Telegram)."""
    if not BOT_TOKEN:
        return err("TELEGRAM_BOT_TOKEN is not set in agent/.env")
    resp = _call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text})
    return ok() if resp["ok"] else err("answerCallbackQuery failed", detail=resp)


# -------------------- Webhook registration --------------------
@mcp.tool("setup_webhook")
def setup_webhook(public_url: str = "", path: str = "/telegram_cm") -> str:
    """Register the Telegram webhook URL (public_url + path).
    If public_url is empty, the current ngrok https URL is used (run start_ngrok first)."""
    if e := _bot_not_ready():
        return err(e)
    if not public_url:
        try:
            tunnels = requests.get("http://127.0.0.1:4040/api/tunnels", timeout=2).json().get("tunnels", [])
            public_url = next((t["public_url"] for t in tunnels if t.get("public_url", "").startswith("https://")), "")
        except (requests.RequestException, ValueError):
            public_url = ""
        if not public_url:
            return err("public_url not provided and no ngrok https tunnel found (run start_ngrok first)")
    if not public_url.startswith("https://"):
        return err("Telegram requires an https webhook URL", public_url=public_url)

    path = "/" + (path or "/telegram").lstrip("/")
    full_url = public_url.rstrip("/") + path
    payload = {"url": full_url, "allowed_updates": ["message", "callback_query"]}
    if WEBHOOK_SECRET:
        payload["secret_token"] = WEBHOOK_SECRET
    resp = _call("setWebhook", payload)
    if not resp["ok"]:
        return err("setWebhook failed", detail=resp)
    return ok(url=full_url, secret_token_enabled=bool(WEBHOOK_SECRET))


@mcp.tool("get_webhook_info")
def get_webhook_info() -> str:
    """Show the webhook currently registered with Telegram."""
    if not BOT_TOKEN:
        return err("TELEGRAM_BOT_TOKEN is not set in agent/.env")
    resp = _call("getWebhookInfo", http="get")
    return ok(info=resp.get("result")) if resp["ok"] else err("getWebhookInfo failed", detail=resp)


@mcp.tool("delete_webhook")
def delete_webhook() -> str:
    """Unregister the Telegram webhook."""
    if not BOT_TOKEN:
        return err("TELEGRAM_BOT_TOKEN is not set in agent/.env")
    resp = _call("deleteWebhook")
    return ok() if resp["ok"] else err("deleteWebhook failed", detail=resp)


# -------------------- Local webhook server (Flask, port 8081) --------------------
@mcp.tool("start_webhook_server")
def start_webhook_server() -> str:
    """Start the local Telegram webhook server (scripts/webhook_server.py on port 8081)."""
    pid = read_pid(WEBHOOK_PIDFILE)
    if is_pid_alive(pid):
        return ok(msg="webhook server already running", pid=pid, port=WEBHOOK_PORT)
    if not WEBHOOK_SCRIPT.exists():
        return err(f"script not found: {WEBHOOK_SCRIPT}")
    # webhook_server.sh launches the server in the background, writes its PID file,
    # waits ~3s and reports whether it survived; run it synchronously and read the result.
    try:
        r = subprocess.run(["bash", str(WEBHOOK_SCRIPT)], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=30)
    except subprocess.TimeoutExpired:
        return err("webhook_server.sh timed out")
    pid = read_pid(WEBHOOK_PIDFILE)
    if r.returncode != 0 or not is_pid_alive(pid):
        return err("webhook server failed to start", output=_scrub(r.stdout + r.stderr)[-1500:])
    return ok(pid=pid, port=WEBHOOK_PORT)


@mcp.tool("stop_webhook_server")
def stop_webhook_server() -> str:
    """Stop the local Telegram webhook server."""
    pid = read_pid(WEBHOOK_PIDFILE)
    if not is_pid_alive(pid):
        remove_file(WEBHOOK_PIDFILE)
        return ok(msg="webhook server was not running")
    gone = terminate(pid)
    remove_file(WEBHOOK_PIDFILE)
    return ok(killed=[pid]) if gone else err("failed to stop webhook server", pid=pid)


@mcp.tool("webhook_server_status")
def webhook_server_status() -> str:
    """Return whether the local Telegram webhook server is running."""
    pid = read_pid(WEBHOOK_PIDFILE)
    running = is_pid_alive(pid)
    return ok(running=running, pid=pid if running else None, port=WEBHOOK_PORT)


if __name__ == "__main__":
    mcp.run(transport="stdio")
