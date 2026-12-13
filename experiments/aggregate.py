#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aggregate.py - 由 experiments/results/exp1_*.csv 聚合出表4-5 與敏感度資料。

輸出：
  thesis_export_v2/tables/表4-5_偵測成效.csv
  thesis_export_v2/raw/exp1_stats_detail.csv       （含 median、n 等細節）
  thesis_export_v2/raw/exp1_sensitivity.csv        （近門檻：每級偵測率）
"""
import csv
import glob
import json
import statistics as st
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "experiments" / "results"
OUT_T = ROOT / "thesis_export_v2" / "tables"
OUT_R = ROOT / "thesis_export_v2" / "raw"

# 攻擊 key -> (論文標籤, 是否封鎖)
LABELS = [
    ("syn_flood", "SYN flood", True),
    ("icmp_flood", "ICMP flood", True),
    ("udp_flood", "UDP flood", True),
    ("port_scan", "連接埠掃描", False),
    ("ssh_net", "SSH 爆破", True),
    ("arp_spoof", "ARP 詐欺", True),
    ("sqli", "SQL 資料隱碼", True),
]


def read_csv(path):
    if not Path(path).exists():
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def fmt_ms(vals):
    """mean±std（秒，3 位）。"""
    vals = [v for v in vals if v is not None]
    if not vals:
        return "—"
    m = st.mean(vals)
    s = st.pstdev(vals) if len(vals) > 1 else 0.0
    return f"{m:.3f}±{s:.3f}"


def stats_for(key, bannable, suf):
    """回傳該攻擊某來源(suf)的指標 dict；若無資料回傳 None。"""
    strong = read_csv(RES / f"exp1_{key}_strong{suf}.csv")
    normal = read_csv(RES / f"exp1_{key}_normal{suf}.csv")
    if not strong and not normal:
        return None
    tp = sum(1 for r in strong if r["outcome"] == "TP")
    fn = sum(1 for r in strong if r["outcome"] == "FN")
    fp = sum(1 for r in normal if r["outcome"] == "FP")
    tn = sum(1 for r in normal if r["outcome"] == "TN")
    det_rate = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    prec = tp / (tp + fp) if (tp + fp) else None
    det_lat = [fnum(r["detect_latency_s"]) for r in strong if r["outcome"] == "TP"]
    det_lat = [v for v in det_lat if v is not None]
    mit_lat = [fnum(r["mitig_latency_s"]) for r in strong if r["outcome"] == "TP"]
    mit_lat = [v for v in mit_lat if v is not None]
    return dict(tp=tp, fn=fn, fp=fp, tn=tn, det_rate=det_rate, fpr=fpr, prec=prec,
                det_lat=det_lat, mit_lat=mit_lat, n_strong=len(strong), n_normal=len(normal),
                row={
                    "偵測率": f"{det_rate*100:.1f}%" if det_rate is not None else "—",
                    "誤報率": f"{fpr*100:.1f}%" if fpr is not None else "—",
                    "精確率": f"{prec*100:.1f}%" if prec is not None else "—",
                    "偵測延遲（秒）": fmt_ms(det_lat),
                    "封鎖生效延遲（秒）": "不適用" if not bannable else fmt_ms(mit_lat),
                })


def main():
    OUT_T.mkdir(parents=True, exist_ok=True)
    OUT_R.mkdir(parents=True, exist_ok=True)

    # 內外部合併比較表（攻擊來源欄）
    cmp_rows = []
    for key, label, bannable in LABELS:
        for origin, suf, oname in (("int", "", "內部 (h1)"), ("ext", "_ext", "外部 (client_ext)")):
            s = stats_for(key, bannable, suf)
            if not s:
                continue
            cmp_rows.append({"攻擊類型": label, "攻擊來源": oname, **s["row"]})
    if cmp_rows:
        with open(OUT_T / "表4-5_偵測成效_內外比較.csv", "w", newline="", encoding="utf-8") as f:
            cols = ["攻擊類型", "攻擊來源", "偵測率", "誤報率", "精確率",
                    "偵測延遲（秒）", "封鎖生效延遲（秒）"]
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader(); w.writerows(cmp_rows)

    table_rows = []
    detail_rows = []
    for key, label, bannable in LABELS:
        strong = read_csv(RES / f"exp1_{key}_strong.csv")
        normal = read_csv(RES / f"exp1_{key}_normal.csv")

        tp = sum(1 for r in strong if r["outcome"] == "TP")
        fn = sum(1 for r in strong if r["outcome"] == "FN")
        fp = sum(1 for r in normal if r["outcome"] == "FP")
        tn = sum(1 for r in normal if r["outcome"] == "TN")

        det_rate = tp / (tp + fn) if (tp + fn) else None
        fpr = fp / (fp + tn) if (fp + tn) else None
        prec = tp / (tp + fp) if (tp + fp) else None

        det_lat = [fnum(r["detect_latency_s"]) for r in strong if r["outcome"] == "TP"]
        mit_lat = [fnum(r["mitig_latency_s"]) for r in strong if r["outcome"] == "TP"]
        mit_lat = [v for v in mit_lat if v is not None]

        table_rows.append({
            "攻擊類型": label,
            "偵測率": f"{det_rate*100:.1f}%" if det_rate is not None else "—",
            "誤報率": f"{fpr*100:.1f}%" if fpr is not None else "—",
            "精確率": f"{prec*100:.1f}%" if prec is not None else "—",
            "偵測延遲（秒）": fmt_ms(det_lat),
            "封鎖生效延遲（秒）": "不適用" if not bannable else fmt_ms(mit_lat),
        })
        dl = [v for v in det_lat if v is not None]
        detail_rows.append({
            "attack": key, "label": label,
            "TP": tp, "FN": fn, "FP": fp, "TN": tn,
            "detection_rate": f"{det_rate:.3f}" if det_rate is not None else "",
            "fpr": f"{fpr:.3f}" if fpr is not None else "",
            "precision": f"{prec:.3f}" if prec is not None else "",
            "detect_lat_mean": f"{st.mean(dl):.3f}" if dl else "",
            "detect_lat_median": f"{st.median(dl):.3f}" if dl else "",
            "detect_lat_std": f"{st.pstdev(dl):.3f}" if len(dl) > 1 else "0.000" if dl else "",
            "detect_lat_min": f"{min(dl):.3f}" if dl else "",
            "detect_lat_max": f"{max(dl):.3f}" if dl else "",
            "mitig_lat_mean": f"{st.mean(mit_lat):.3f}" if mit_lat else "",
            "n_strong": len(strong), "n_normal": len(normal),
        })

    # 表4-5
    with open(OUT_T / "表4-5_偵測成效.csv", "w", newline="", encoding="utf-8") as f:
        cols = ["攻擊類型", "偵測率", "誤報率", "精確率", "偵測延遲（秒）", "封鎖生效延遲（秒）"]
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(table_rows)

    # 明細
    with open(OUT_R / "exp1_stats_detail.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(detail_rows[0].keys()))
        w.writeheader()
        w.writerows(detail_rows)

    # 敏感度
    sens = []
    for f in sorted(glob.glob(str(RES / "exp1_*_near.csv"))):
        key = Path(f).stem.replace("exp1_", "").replace("_near", "")
        rows = read_csv(f)
        bylv = {}
        for r in rows:
            lv = r.get("target") or (r["trial"].split("-")[0] if "-" in r["trial"] else "")
            bylv.setdefault(lv, []).append(r)
        for lv, rs in sorted(bylv.items(), key=lambda kv: float(kv[0]) if kv[0] else 0):
            tp = sum(1 for r in rs if r["outcome"] == "TP")
            meas = [fnum(r["measured"]) for r in rs if r["outcome"] == "TP" and fnum(r["measured"])]
            sens.append({
                "attack": key, "target_level": lv, "reps": len(rs),
                "detected": tp, "detection_rate": f"{tp/len(rs):.3f}" if rs else "",
                "mean_measured": f"{st.mean(meas):.1f}" if meas else "",
            })
    with open(OUT_R / "exp1_sensitivity.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["attack", "target_level", "reps", "detected",
                                          "detection_rate", "mean_measured"])
        w.writeheader()
        w.writerows(sens)

    print("== 表4-5 ==")
    for r in table_rows:
        print(r)
    print(f"\n寫入：{OUT_T/'表4-5_偵測成效.csv'}")
    print(f"      {OUT_R/'exp1_stats_detail.csv'}")
    print(f"      {OUT_R/'exp1_sensitivity.csv'}（{len(sens)} 列）")


if __name__ == "__main__":
    main()
