"""Shared helpers for network-skill scripts.

Every script prints exactly one JSON object to stdout and never exits non-zero,
because ADK's run_skill_script drops stdout when a script raises SystemExit(!=0).
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys

REST_URL = os.environ.get("MININET_REST_URL", "http://127.0.0.1:8080").rstrip("/")
DEFAULT_TIMEOUT = 10
EXEC_TIMEOUT = 30


class ArgError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    """ArgumentParser that raises instead of calling sys.exit()."""

    def error(self, message):
        raise ArgError(f"{message}. {self.format_usage().strip()}")


def clean(value):
    if value is None:
        return None
    return str(value).strip().strip("'").strip('"').strip()


def emit(result):
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def run(main):
    """Run main() and always emit a JSON result."""
    try:
        result = main()
    except ArgError as e:
        result = {"status": "error", "error_type": "invalid_arguments", "message": str(e)}
    except Exception as e:  # noqa: BLE001
        result = {"status": "error", "error_type": type(e).__name__, "message": str(e)}
    emit(result)


# ---------------------------------------------------------------- REST API

def _requests():
    import requests
    return requests


def rest(method, path, timeout=DEFAULT_TIMEOUT, **kwargs):
    """Call the Mininet REST API. Returns {ok, http_status, data|text|error}."""
    requests = _requests()
    url = f"{REST_URL}{path}"
    try:
        resp = requests.request(method, url, timeout=timeout, **kwargs)
    except requests.exceptions.ConnectionError:
        return {
            "ok": False,
            "error": f"Cannot connect to Mininet REST API at {REST_URL}. Is Platform.py running?",
        }
    except requests.exceptions.Timeout:
        return {"ok": False, "error": f"Request to {url} timed out after {timeout}s"}

    out = {"ok": resp.ok, "http_status": resp.status_code}
    text = resp.text.strip()
    try:
        out["data"] = resp.json()
    except ValueError:
        if text:
            out["text"] = text[:2000]
    if not resp.ok:
        out["error"] = f"HTTP {resp.status_code} from {method} {path}"
    return out


def list_nodes():
    r = rest("GET", "/nodes")
    if not r["ok"]:
        raise RuntimeError(r.get("error"))
    return r["data"].get("nodes", [])


def list_links():
    r = rest("GET", "/links")
    if not r["ok"]:
        raise RuntimeError(r.get("error"))
    return r["data"].get("links", [])


# ---------------------------------------------------------------- node exec

_SHELL_META = set("|&;<>()$`\\\"'*?[]#~{}\n")


def node_exec(node, command, timeout=EXEC_TIMEOUT):
    """Run a simple command (no pipes / quotes / shell syntax) inside a Mininet node.

    Uses `mx` for normal hosts; falls back to `docker exec mn.<node>` for
    Containernet docker nodes (e.g. web/db servers built by build_* scripts).
    `mx` rebuilds the command with `$*` + `eval`, which drops quoting, so the
    command is passed as plain words and shell syntax is rejected.
    Returns {ok, returncode, stdout, stderr, via}.
    """
    if _SHELL_META & set(command):
        raise ValueError(f"node_exec only accepts simple commands without shell syntax: {command!r}")
    words = shlex.split(command)

    def _run(argv, via):
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return {"ok": p.returncode == 0, "returncode": p.returncode,
                    "stdout": p.stdout, "stderr": p.stderr.strip(), "via": via}
        except FileNotFoundError:
            return {"ok": False, "returncode": 127, "stdout": "",
                    "stderr": f"{argv[0]} not found", "via": via}
        except subprocess.TimeoutExpired as e:
            return {"ok": False, "returncode": -1, "stdout": e.stdout or "",
                    "stderr": f"timed out after {timeout}s", "via": via}

    r = _run(["mx", node, *words], "mx")
    # mx exit 3 = "Could not find Mininet host"
    # mx exit 2 = "found multiple mininet:<node> processes" (Containernet docker nodes)
    if r["returncode"] in (2, 3) or "Could not find Mininet host" in r["stdout"] \
            or "found multiple mininet:" in r["stdout"]:
        d = _run(["docker", "exec", f"mn.{node}", *words], "docker")
        if "No such container" in d["stderr"] or d["returncode"] == 127:
            return {"ok": False, "returncode": 3, "stdout": "", "via": "mx+docker",
                    "stderr": f"Node '{node}' not found: not a running Mininet host or docker node "
                              f"(is Platform.py running and is the name correct?)"}
        return d
    return r


def node_ipv4(node):
    """Return {intf: 'a.b.c.d/nn'} for all non-loopback IPv4 addresses of a node."""
    r = node_exec(node, "ip -4 -o addr show")
    if not r["ok"]:
        raise RuntimeError(r["stderr"] or r["stdout"].strip() or f"cannot query {node}")
    addrs = {}
    for line in r["stdout"].splitlines():
        m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\S+)", line)
        if m and m.group(1) != "lo":
            addrs[m.group(1)] = m.group(2)
    return addrs


def primary_ip(node):
    """Prefer <node>-eth0, else the first non-loopback IPv4. Returns IP without prefix or None."""
    addrs = node_ipv4(node)
    cidr = addrs.get(f"{node}-eth0") or next(iter(addrs.values()), None)
    return cidr.split("/")[0] if cidr else None
