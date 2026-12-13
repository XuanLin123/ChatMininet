"""Start a simple python http.server on a node.

Usage: build_http_server.py --node h1 [--port 8000]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, rest, run


def main():
    p = Parser(description="Start HTTP server on a node")
    p.add_argument("--node", required=True)
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    node = clean(a.node)

    r = rest("GET", f"/HttpServer/{node}/{a.port}")
    data = r.get("data") or {}
    if not r["ok"] or data.get("status") == "error":
        return {"status": "error", "node": node, "message": r.get("error") or data.get("message")}
    return {"status": "success", "node": node, "port": a.port, "url_hint": f"http://<{node}-ip>:{a.port}/"}


if __name__ == "__main__":
    run(main)
