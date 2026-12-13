"""Build a Web Server container (PHP 8.2 + Apache) as a Mininet docker node.

Usage: build_web_server.py --node web1 --ip 192.168.20.10 [--port 80]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, rest, run

TIMEOUT = 180  # docker pull / container start can be slow


def main():
    p = Parser(description="Build web server")
    p.add_argument("--node", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--port", type=int, default=80)
    a = p.parse_args()
    node, ip = clean(a.node), clean(a.ip)

    payload = {"node_name": node, "ip": ip, "web_port": a.port}
    r = rest("POST", "/WebServer/add", json=payload, timeout=TIMEOUT)
    data = r.get("data") or {}
    if not r["ok"] or data.get("status") == "error":
        return {"status": "error", "node": node, "message": r.get("error") or data.get("message"), "server": data}
    return {"status": "success", "node": node, "ip": ip, "port": a.port, "server": data}


if __name__ == "__main__":
    run(main)
