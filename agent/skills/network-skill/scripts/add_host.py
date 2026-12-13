"""Add a new host to the running topology.

Usage: add_host.py --name h9
Note: a new host has no interface yet, so its IP cannot be set here.
      Run add_link.py (host <-> switch) first, then change_ip.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, list_nodes, rest, run


def main():
    p = Parser(description="Add a host")
    p.add_argument("--name", required=True)
    a = p.parse_args()
    name = clean(a.name)

    if name in list_nodes():
        return {"status": "error", "host": name, "message": f"{name} already exists"}

    r = rest("GET", f"/hosts/{name}/add")
    if not r["ok"]:
        return {"status": "error", "host": name, "message": r.get("error")}
    if name not in list_nodes():
        return {"status": "error", "host": name, "message": "REST call returned OK but host is not in topology"}
    return {"status": "success", "host": name,
            "next_steps": [f"add_link.py --node1 {name} --node2 <switch>",
                           f"change_ip.py --node {name} --ip <a.b.c.d/nn>"]}


if __name__ == "__main__":
    run(main)
