"""Build a SQL Server container (MariaDB) as a Mininet docker node.

Usage: build_sql_server.py --node db1 --ip 192.168.20.101 [--port 3306]
           [--root_passwd admin] [--client_user app_client] [--client_passwd client_passwd]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, rest, run

TIMEOUT = 180


def main():
    p = Parser(description="Build SQL server")
    p.add_argument("--node", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--port", type=int, default=3306)
    p.add_argument("--root_passwd", default="admin")
    p.add_argument("--client_user", default="app_client")
    p.add_argument("--client_passwd", default="client_passwd")
    a = p.parse_args()
    node, ip = clean(a.node), clean(a.ip)

    payload = {"node_name": node, "ip": ip, "port": a.port,
               "root_passwd": clean(a.root_passwd),
               "client_user": clean(a.client_user),
               "client_passwd": clean(a.client_passwd)}
    r = rest("POST", "/SQLServer/add", json=payload, timeout=TIMEOUT)
    data = r.get("data") or {}
    if not r["ok"] or data.get("status") == "error":
        return {"status": "error", "node": node, "message": r.get("error") or data.get("message"), "server": data}
    return {"status": "success", "node": node, "ip": ip, "port": a.port,
            "client_user": payload["client_user"], "server": data}


if __name__ == "__main__":
    run(main)
