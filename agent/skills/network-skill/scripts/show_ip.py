"""Show the IPv4 addresses of a Mininet node.

Usage: show_ip.py --node h1
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, node_ipv4, run


def main():
    p = Parser(description="Show IPv4 addresses of a node")
    p.add_argument("--node", required=True, help="node name, e.g. h1")
    a = p.parse_args()
    node = clean(a.node)

    addrs = node_ipv4(node)
    if not addrs:
        return {"status": "error", "node": node, "message": f"{node} has no IPv4 address"}
    primary = addrs.get(f"{node}-eth0") or next(iter(addrs.values()))
    return {"status": "success", "node": node, "ip": primary.split("/")[0], "interfaces": addrs}


if __name__ == "__main__":
    run(main)
