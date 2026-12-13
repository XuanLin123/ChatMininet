"""Check whether a node exists in the running topology.

Usage: is_node_in_topology.py --node h1
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, list_nodes, run


def main():
    p = Parser(description="Check whether a node exists")
    p.add_argument("--node", required=True)
    a = p.parse_args()
    node = clean(a.node)

    nodes = list_nodes()
    exact = node in nodes
    match = node if exact else next((n for n in nodes if n.lower() == node.lower()), None)
    return {"status": "success", "node": node, "exists": match is not None, "matched_name": match}


if __name__ == "__main__":
    run(main)
