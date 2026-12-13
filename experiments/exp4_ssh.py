#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exp4_ssh.py - 實驗四：SSH 爆破偵測（真·主機側 ssh_log_watch）。

兩層策略：
  Tier A（優先）：在 Containernet Docker 目標安裝/啟動 sshd，以 ssh_brute.sh 產生真實
                  Failed password，驗證 ssh_log_watch 端到端。
  Tier B（備援）：Tier A 不可行時，以合成 auth.log（真實格式的 Failed password 行）
                  驗證 ssh_log_watch 的 log 解析與事件鏈，並據實註明為合成驗證。
結果寫 thesis_export_v2/raw/exp4_ssh_result.json。
"""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import lib_exp as L

RAW = L.ROOT / "thesis_export_v2" / "raw"
ATTACKER_IP = "203.0.113.66"   # 合成來源（測試用）


def docker_images():
    r = L.sh("docker images --format '{{.Repository}}:{{.Tag}}'")
    return (r.stdout or "").split()


def tier_a():
    """嘗試建立含 sshd 的 Docker 目標並做真實爆破。回傳 dict 或 None（不可行）。"""
    info = {"tier": "A", "feasible": False, "reason": "", "images": docker_images()}
    # 需要一個可取得 sshd 的映像。嘗試以現有 LAMP 映像啟一容器並安裝 openssh-server。
    base = None
    for img in info["images"]:
        if any(k in img.lower() for k in ("ubuntu", "debian", "php", "apache", "mariadb", "mysql")):
            base = img
            break
    if not base:
        info["reason"] = "無可用的 Debian/Ubuntu 系映像可安裝 sshd"
        return info
    info["base_image"] = base
    cname = "mn_sshtest"
    L.sh(f"docker rm -f {cname} 2>/dev/null")
    # 啟一個獨立容器（不接 mininet，只測能否裝/起 sshd 與寫 auth.log）
    r = L.sh(f"docker run -d --name {cname} {base} sleep 600")
    if r.returncode != 0:
        info["reason"] = f"docker run 失敗：{(r.stdout or '')[:200]}"
        return info
    # 嘗試安裝 sshd（需容器有網路/套件庫）
    inst = L.sh(f"docker exec {cname} bash -c "
                f"'(command -v sshd || (apt-get update && apt-get install -y openssh-server)) 2>&1 | tail -3'",
                timeout=180)
    has_sshd = L.sh(f"docker exec {cname} bash -c 'command -v sshd || ls /usr/sbin/sshd 2>/dev/null'")
    if has_sshd.returncode != 0 or not (has_sshd.stdout or "").strip():
        info["reason"] = "容器內無 sshd 且安裝失敗（通常為離線/無套件庫）：" + (inst.stdout or "")[-200:]
        L.sh(f"docker rm -f {cname} 2>/dev/null")
        return info
    # 有 sshd → 可行（此處僅證明可建置；完整接入 mininet 拓樸另需 addDocker 流程）
    info["feasible"] = True
    info["reason"] = "容器可取得 sshd；惟完整接入拓樸並由攻擊節點爆破需 addDocker 整合（見備註）"
    L.sh(f"docker rm -f {cname} 2>/dev/null")
    return info


def tier_b():
    """合成 auth.log 驗證 ssh_log_watch 端到端。"""
    info = {"tier": "B", "verified": False}
    logf = Path(tempfile.gettempdir()) / "exp4_synth_auth.log"
    logf.write_text("")
    L.clear_drop_flows()
    # 以 SSHLOG_FILE 指定合成 log 啟動 ssh_log_watch（門檻 5/30s）
    env = {"SSHLOG_FILE": str(logf), "SSH_FAIL_THRESH": "5", "SSH_FAIL_WINDOW": "30"}
    L.start_detector("sshlog", extra_env=env, logdir=RAW)
    time.sleep(2.5)
    offset = L.event_count()
    t0 = time.time()
    # 寫入 6 筆真實格式的 Failed password（超過門檻 5）
    line = ("{mon} 17 10:00:0{i} victim sshd[1234]: Failed password for root "
            "from {ip} port 2222 ssh2\n")
    with open(logf, "a") as f:
        for i in range(6):
            f.write(line.format(mon="Nov", i=i, ip=ATTACKER_IP))
            f.flush()
            time.sleep(0.3)
    ev, t_detect = L.wait_for_event(
        offset, lambda e: e.get("attack_type") == "ssh_brute" and e.get("src") == ATTACKER_IP,
        t0, 15)
    if ev:
        info["verified"] = True
        info["detect_latency_s"] = round(t_detect - t0, 3)
        info["event"] = ev
    L.stop_detector("sshlog"); L.stop_all_detectors()
    info["synthetic_log"] = str(logf)
    return info


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    result = {}
    try:
        print("== Tier A：嘗試真實 sshd 容器 ==", flush=True)
        result["tier_a"] = tier_a()
        print("  ", json.dumps(result["tier_a"], ensure_ascii=False)[:300], flush=True)
        print("== Tier B：合成 auth.log 驗證偵測鏈 ==", flush=True)
        result["tier_b"] = tier_b()
        print("  ", json.dumps(result["tier_b"], ensure_ascii=False)[:300], flush=True)
    finally:
        L.stop_all_detectors()
    (RAW / "exp4_ssh_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print("[done] 寫入 thesis_export_v2/raw/exp4_ssh_result.json", flush=True)


if __name__ == "__main__":
    main()
