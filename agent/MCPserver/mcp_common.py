"""Shared paths and helpers for the MCP servers under agent/MCPserver.

MCP stdio servers must never print to stdout (it carries the protocol),
so every helper here returns values instead of printing.
"""
import ipaddress
import json
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

AGENT_DIR    = Path(__file__).resolve().parents[1]          # .../ChatSDN/agent
PROJECT_ROOT = AGENT_DIR.parent                              # .../ChatSDN
ENV_FILE     = AGENT_DIR / ".env"
SCRIPTS_DIR  = PROJECT_ROOT / "scripts"
RUN_DIR      = SCRIPTS_DIR / "run"
LOG_DIR      = SCRIPTS_DIR / "logs"

load_dotenv(ENV_FILE)
RUN_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)


def ok(**kwargs) -> str:
    return json.dumps({"ok": True, **kwargs}, ensure_ascii=False)


def err(msg: str, **kwargs) -> str:
    return json.dumps({"ok": False, "error": msg, **kwargs}, ensure_ascii=False)


def read_pid(path) -> Optional[int]:
    try:
        text = Path(path).read_text().strip()
        return int(text) if text else None
    except (OSError, ValueError):
        return None


def write_pid(path, pid: int) -> None:
    Path(path).write_text(str(pid))


def remove_file(path) -> None:
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass


def is_pid_alive(pid: Optional[int]) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:      # exists but owned by another user
        return True


def pgrep(pattern: str) -> list:
    try:
        out = subprocess.check_output(["pgrep", "-f", pattern], text=True)
        own = os.getpid()
        return [int(x) for x in out.split() if int(x) != own]
    except subprocess.CalledProcessError:
        return []


def terminate(pid: int, wait_sec: float = 3.0) -> bool:
    """SIGTERM, then SIGKILL if still alive. Returns True if the process is gone."""
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.2)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return not is_pid_alive(pid)


def tail(path, n: int) -> list:
    try:
        lines = Path(path).read_text(errors="replace").splitlines()
    except OSError:
        return []
    return [ln for ln in lines[-max(n, 0):] if ln.strip()]


def valid_ipv4(ip: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(ip.strip()), ipaddress.IPv4Address)
    except ValueError:
        return False
