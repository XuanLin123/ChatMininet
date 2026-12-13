#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Task2 figure: SYN-RECV backlog drain vs service availability after SDN block.
Use SYSTEM python3 (matplotlib 3.1.x). ASCII labels to avoid CJK font issues."""
import csv
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "thesis_export_v2" / "raw"
FIG = ROOT / "thesis_export_v2" / "figures"
plt.rcParams["axes.unicode_minus"] = False

rows = list(csv.DictReader(open(RAW / "exp_synrecv_sdn_block.csv")))
mk = json.loads((RAW / "exp_synrecv_markers.json").read_text())
t = [float(r["rel_s"]) for r in rows]
sr = [int(r["synrecv"]) for r in rows]
ok = [int(r["probe_ok"]) for r in rows]
t0 = mk["attack_start"]
ban_rel = mk["ban"] - t0

fig, ax1 = plt.subplots(figsize=(9, 4.2), dpi=320)

for i in range(len(t) - 1):
    ax1.axvspan(t[i], t[i + 1], color=("#d6f5d6" if ok[i] else "#f9d6d6"), zorder=0)

ax1.step(t, sr, where="post", color="#c0392b", lw=2)
ax1.axhline(8, color="#888888", ls=":", lw=1)
ax1.text(max(t), 8.1, "backlog=8", ha="right", va="bottom", color="#666666", fontsize=9)
ax1.set_xlabel("Time relative to attack start (s)")
ax1.set_ylabel("SYN-RECV (half-open connections)")
ax1.set_ylim(-0.5, 9)
ax1.set_xlim(min(t), max(t))

ax1.axvline(0.0, color="#e67e22", lw=1.5, ls="--")
ax1.axvline(ban_rel, color="#2980b9", lw=1.5, ls="--")
recov = next((tt for tt, o in zip(t, ok) if tt > ban_rel and o == 1), None)
if recov is not None:
    ax1.axvline(recov, color="#27ae60", lw=1.5, ls="--")
    ax1.annotate(f"service restored +{recov:.1f}s\n({recov-ban_rel:.1f}s after block)",
                 xy=(recov, 6), xytext=(recov + 2, 7.1), fontsize=9, color="#1e8449",
                 arrowprops=dict(arrowstyle="->", color="#1e8449"))
ax1.annotate("attack start", xy=(0, 8.6), xytext=(0.3, 8.6), fontsize=9, color="#b9770e")
ax1.annotate(f"SDN block +{ban_rel:.1f}s", xy=(ban_rel, 2), xytext=(ban_rel + 1.2, 1.1),
             fontsize=9, color="#1f6aa5",
             arrowprops=dict(arrowstyle="->", color="#1f6aa5"))

handles = [plt.Line2D([], [], color="#c0392b", lw=2, label="SYN-RECV count"),
           Patch(facecolor="#d6f5d6", label="service up (probe ok)"),
           Patch(facecolor="#f9d6d6", label="service down (probe timeout)")]
ax1.legend(handles=handles, loc="upper right", fontsize=9, framealpha=0.9)

ax1.set_title(f"~{recov-ban_rel:.0f}s outage after SDN block: new connections refused until "
              f"half-open queue drains (tcp_synack_retries={mk.get('synack_retries')})",
              fontsize=9.5)
fig.tight_layout()
out = FIG / "fig_synrecv_outage.png"
fig.savefig(out)
print("wrote", out)
