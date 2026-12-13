"""Test whether node A can ping node B (or an IP).

Usage: ping_test.py --src h1 --dst h2 [--count 4]
"""
import re
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, node_exec, primary_ip, run

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def main():
    p = Parser(description="Ping test between two nodes")
    p.add_argument("--src", required=True, help="source node name")
    p.add_argument("--dst", required=True, help="destination node name or IPv4 address")
    p.add_argument("--count", type=int, default=4)
    a = p.parse_args()
    src, dst = clean(a.src), clean(a.dst)

    dst_ip = dst if IP_RE.match(dst) else primary_ip(dst)
    if not dst_ip:
        return {"status": "error", "src": src, "dst": dst, "message": f"{dst} has no IPv4 address"}

    r = node_exec(src, f"ping -c {a.count} -W 1 {dst_ip}", timeout=a.count * 2 + 10)
    out = r["stdout"]
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?([\d.]+)% packet loss", out)
    if not m:
        return {"status": "error", "src": src, "dst": dst, "dst_ip": dst_ip,
                "message": r["stderr"] or out.strip() or "no ping output"}
    sent, recv, loss = int(m.group(1)), int(m.group(2)), float(m.group(3))
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", out)
    return {
        "status": "success",
        "reachable": recv > 0,
        "src": src, "dst": dst, "dst_ip": dst_ip,
        "transmitted": sent, "received": recv, "packet_loss_pct": loss,
        "rtt_avg_ms": float(rtt.group(2)) if rtt else None,
    }


if __name__ == "__main__":
    run(main)
