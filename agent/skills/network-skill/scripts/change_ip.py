"""Change the IP address of a node's default interface, and (by default) set its
default route to the subnet's gateway so the node can reach other subnets.

Usage:
  change_ip.py --node h9 --ip 192.168.10.9/24
      → IP 設為 192.168.10.9/24，default route 自動設為該子網第一個可用位址 (192.168.10.1)
  change_ip.py --node h9 --ip 10.0.10.9/24
      → gateway 自動推成 10.0.10.1 (r1，與 Faucet 無關)
  change_ip.py --node h9 --ip 192.168.10.9/24 --gateway 192.168.10.254   → 自訂閘道
  change_ip.py --node h9 --ip 192.168.10.9/24 --gateway none             → 只設 IP，不動路由

gateway 是從「節點自己的子網」推算（.1 慣例），不綁定任何特定控制器；
設路由為 best-effort：即使失敗，IP 變更仍算成功。
"""
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, node_exec, node_ipv4, rest, run


def main():
    p = Parser(description="Change node IP (+ default route)")
    p.add_argument("--node", required=True)
    p.add_argument("--ip", required=True, help="a.b.c.d or a.b.c.d/nn")
    p.add_argument("--prefix", type=int, default=None, help="prefix length (default 24)")
    p.add_argument("--gateway", default="auto",
                   help="auto=用子網第一個可用位址(.1); 指定 IP=自訂閘道; none=不設 default route")
    a = p.parse_args()
    node, ip = clean(a.node), clean(a.ip)
    prefix = a.prefix
    if "/" in ip:
        ip, pfx = ip.split("/", 1)
        prefix = prefix or int(pfx)
    prefix = prefix or 24

    # 1) 設定 IP
    r = rest("GET", f"/nodes/{node}/{ip}/{prefix}")
    if not r["ok"]:
        return {"status": "error", "node": node, "message": r.get("error"),
                "hint": "If this is a newly added host, add a link to it first."}
    addrs = node_ipv4(node)
    applied = any(v == f"{ip}/{prefix}" for v in addrs.values())
    if not applied:
        return {"status": "error", "node": node, "requested": f"{ip}/{prefix}",
                "interfaces": addrs, "message": "IP not found on node after change"}

    result = {"status": "success", "node": node, "requested": f"{ip}/{prefix}", "interfaces": addrs}

    # 2) 設定 default route (best-effort，不影響 IP 變更的成功)
    gw_opt = clean(a.gateway)
    if gw_opt.lower() == "none":
        result["default_route"] = {"set": False, "reason": "skipped (--gateway none)"}
        return result

    gw = None
    if gw_opt.lower() == "auto":
        try:
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            hosts = list(net.hosts())
            gw = str(hosts[0]) if hosts else None          # 子網第一個可用位址，/24 → .1
        except ValueError:
            gw = None
    else:
        gw = gw_opt

    if not gw or gw == ip:
        result["default_route"] = {"set": False,
                                   "reason": "無法推算閘道 (子網太小或節點即為 .1)；可用 --gateway 指定"}
        return result

    rr = node_exec(node, f"ip route replace default via {gw}")
    result["default_route"] = {"set": bool(rr["ok"]), "gateway": gw,
                               **({} if rr["ok"] else {"note": (rr["stderr"] or "route set failed").strip()
                                                               + " (non-fatal)"})}
    return result


if __name__ == "__main__":
    run(main)
