"""List hosts, switches and links of the running topology.

Usage: list_topology.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, rest, run


def main():
    Parser(description="List topology").parse_args()
    result = {"status": "success"}
    for key, path in (("nodes", "/nodes"), ("hosts", "/hosts"), ("switches", "/switches"), ("links", "/links")):
        r = rest("GET", path)
        if not r["ok"]:
            return {"status": "error", "message": r.get("error")}
        result[key] = r["data"].get(key, [])
    result["links"] = [f"{l['node1']}({l['intf1']}) <-> {l['node2']}({l['intf2']})" for l in result["links"]]
    return result


if __name__ == "__main__":
    run(main)
