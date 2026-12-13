#!/usr/bin/env python3
"""
Ngrok_server.py - MCP tools for managing an ngrok HTTP tunnel
(used to expose the Telegram webhook server to the internet).

Tools (all return a JSON string):
 - start_ngrok(port: int = 8081)
 - get_ngrok_url()
 - stop_ngrok()
"""
import os
import shutil
import subprocess
import time
from typing import Optional

import requests
from mcp.server.fastmcp import FastMCP

from mcp_common import LOG_DIR, RUN_DIR, err, is_pid_alive, ok, pgrep, read_pid, remove_file, tail, terminate, write_pid

NGROK_BIN   = shutil.which("ngrok") or "/usr/local/bin/ngrok"
NGROK_TOKEN = os.getenv("NGROK_AUTH_TOKEN", "")
NGROK_API   = "http://127.0.0.1:4040/api/tunnels"
PIDFILE     = RUN_DIR / "ngrok.pid"
LOGFILE     = LOG_DIR / "ngrok.log"

mcp = FastMCP("adk_mcp_ngrok", log_level="WARNING")  # INFO log 會洗版 agent 終端機


def _running_pid() -> Optional[int]:
    pid = read_pid(PIDFILE)
    if is_pid_alive(pid):
        return pid
    pids = pgrep(f"{NGROK_BIN} http")
    return pids[0] if pids else None


def _public_url(retries: int = 5) -> Optional[str]:
    """Return the https tunnel URL from ngrok's local API (Telegram requires https)."""
    for i in range(retries):
        try:
            tunnels = requests.get(NGROK_API, timeout=2).json().get("tunnels", [])
            urls = [t.get("public_url", "") for t in tunnels]
            https = [u for u in urls if u.startswith("https://")]
            if https or urls:
                return (https or urls)[0]
        except (requests.RequestException, ValueError):
            pass
        if i < retries - 1:
            time.sleep(1.5)
    return None


@mcp.tool("start_ngrok")
def start_ngrok(port: int = 8081) -> str:
    """Start an ngrok https tunnel to a local port (default 8081 = Telegram webhook server).
    Returns {"ok", "public_url", "pid"}. If ngrok is already running, returns its current URL."""
    if not NGROK_TOKEN:
        return err("NGROK_AUTH_TOKEN is not set in agent/.env")
    if not os.path.exists(NGROK_BIN):
        return err(f"ngrok binary not found: {NGROK_BIN}")

    pid = _running_pid()
    if pid:
        return ok(msg="already running", public_url=_public_url(retries=2), pid=pid)

    env = {**os.environ, "NGROK_AUTHTOKEN": NGROK_TOKEN}
    with open(LOGFILE, "a") as log:
        proc = subprocess.Popen(
            [NGROK_BIN, "http", str(port), "--log", "stdout", "--log-format", "logfmt"],
            stdout=log, stderr=log, stdin=subprocess.DEVNULL, env=env, start_new_session=True,
        )
    write_pid(PIDFILE, proc.pid)

    url = _public_url(retries=8)
    if url:
        return ok(public_url=url, pid=proc.pid, port=port)
    alive = proc.poll() is None
    return err("ngrok started but no public URL was found" if alive else "ngrok exited immediately",
               pid=proc.pid, running=alive, log_tail=tail(LOGFILE, 10))


@mcp.tool("get_ngrok_url")
def get_ngrok_url() -> str:
    """Return the current ngrok public URL and whether ngrok is running."""
    pid = _running_pid()
    if not pid:
        return err("ngrok is not running", running=False)
    url = _public_url(retries=2)
    return ok(public_url=url, running=True, pid=pid) if url else err("ngrok is running but no tunnel URL found", running=True, pid=pid)


@mcp.tool("stop_ngrok")
def stop_ngrok() -> str:
    """Stop the ngrok tunnel."""
    killed = []
    pids = {p for p in [read_pid(PIDFILE), *pgrep(f"{NGROK_BIN} http")] if is_pid_alive(p)}
    for pid in pids:
        if terminate(pid):
            killed.append(pid)
    remove_file(PIDFILE)
    return ok(killed=killed, msg="stopped" if killed else "ngrok was not running")


if __name__ == "__main__":
    mcp.run(transport="stdio")
