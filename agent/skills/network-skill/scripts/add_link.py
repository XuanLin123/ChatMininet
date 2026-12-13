"""Add a link between two nodes.

Usage: add_link.py --node1 h9 --node2 s1
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, list_links, list_nodes, rest, run


def _linked(a, b):
    return any({l["node1"], l["node2"]} == {a, b} for l in list_links())


def main():
    p = Parser(description="Add a link")
    p.add_argument("--node1", required=True)
    p.add_argument("--node2", required=True)
    a = p.parse_args()
    n1, n2 = clean(a.node1), clean(a.node2)

    nodes = list_nodes()
    missing = [n for n in (n1, n2) if n not in nodes]
    if missing:
        return {"status": "error", "message": f"node(s) not in topology: {', '.join(missing)}"}

    r = rest("GET", f"/links/{n1}-{n2}/add")
    if not r["ok"]:
        return {"status": "error", "node1": n1, "node2": n2, "message": r.get("error")}
    if not _linked(n1, n2):
        return {"status": "error", "node1": n1, "node2": n2, "message": "REST call returned OK but link not found"}
    return {"status": "success", "node1": n1, "node2": n2}


if __name__ == "__main__":
    run(main)
