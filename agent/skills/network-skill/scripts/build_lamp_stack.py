"""Build a LAMP stack: SQL server + Web server + app connection between them.

Usage: build_lamp_stack.py --web_node web1 --web_ip 192.168.20.10
           --db_node db1 --db_ip 192.168.20.101
           [--web_port 80] [--db_port 3306] [--root_passwd admin]
           [--client_user app_client] [--client_passwd client_passwd]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import Parser, clean, rest, run

TIMEOUT = 180
DB_NAME = "sqli_test_db"


def _step(name, path, payload):
    r = rest("POST", path, json=payload, timeout=TIMEOUT)
    data = r.get("data") or {}
    if not r["ok"] or data.get("status") == "error":
        raise _StepFailed(name, r.get("error") or data.get("message") or "unknown error", data)
    return data


class _StepFailed(Exception):
    def __init__(self, step, message, data):
        super().__init__(message)
        self.step, self.data = step, data


def main():
    p = Parser(description="Build LAMP stack")
    p.add_argument("--web_node", required=True)
    p.add_argument("--web_ip", required=True)
    p.add_argument("--db_node", required=True)
    p.add_argument("--db_ip", required=True)
    p.add_argument("--web_port", type=int, default=80)
    p.add_argument("--db_port", type=int, default=3306)
    p.add_argument("--root_passwd", default="admin")
    p.add_argument("--client_user", default="app_client")
    p.add_argument("--client_passwd", default="client_passwd")
    a = p.parse_args()
    web, web_ip, db, db_ip = clean(a.web_node), clean(a.web_ip), clean(a.db_node), clean(a.db_ip)
    user, passwd = clean(a.client_user), clean(a.client_passwd)

    steps = {}
    try:
        steps["sql_server"] = _step("BuildSQLServer", "/SQLServer/add", {
            "node_name": db, "ip": db_ip, "port": a.db_port,
            "root_passwd": clean(a.root_passwd), "client_user": user, "client_passwd": passwd})
        steps["web_server"] = _step("BuildWebServer", "/WebServer/add", {
            "node_name": web, "ip": web_ip, "web_port": a.web_port})
        steps["app_link"] = _step("ConfigureAppConnection", "/configure_app_link", {
            "web_node_name": web, "db_node_name": db,
            "db_user": user, "db_password": passwd, "db_name": DB_NAME})
    except _StepFailed as e:
        return {"status": "error", "failed_step": e.step, "message": str(e),
                "completed_steps": list(steps), "server": e.data}

    return {
        "status": "success",
        "web_server": {"name": web, "ip": web_ip, "url": f"http://{web_ip}:{a.web_port}/login.php"},
        "database": {"name": db, "ip": db_ip, "port": a.db_port, "user": user, "db_name": DB_NAME},
        "steps": steps,
    }


if __name__ == "__main__":
    run(main)
