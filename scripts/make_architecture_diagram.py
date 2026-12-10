"""Generate docs/architecture.png (1800x1125) with matplotlib."""

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path(__file__).resolve().parent.parent / "docs" / "architecture.png"

fig, ax = plt.subplots(figsize=(12, 7.5), dpi=150)
ax.set_xlim(0, 12)
ax.set_ylim(0, 7.5)
ax.axis("off")
fig.patch.set_facecolor("white")

NAVY = "#1f3864"
TEAL = "#0e7c7b"
LIGHT = "#e8eef6"
LIGHT_TEAL = "#e2f2f1"
AMBER = "#fff3d6"


def box(x, y, w, h, title, body, face=LIGHT, edge=NAVY):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.05,rounding_size=0.10",
        facecolor=face, edgecolor=edge, linewidth=1.4))
    ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="top",
            fontsize=10, fontweight="bold", color=NAVY)
    ax.text(x + w / 2, y + h - 0.62, body, ha="center", va="top",
            fontsize=7.8, color="#333333", linespacing=1.6)


def arrow(x1, y1, x2, y2, color=NAVY):
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14,
        linewidth=1.4, color=color, shrinkA=2, shrinkB=2))


ax.text(6, 7.28, "Healthcare Linux Audit & File Integrity Monitor",
        ha="center", va="center", fontsize=14, fontweight="bold", color=NAVY)
ax.text(6, 6.95, "Synthetic auditd logs  •  SHA-256 file integrity  •  HIPAA control mapping",
        ha="center", va="center", fontsize=9, color="#555555")

# Row 1: sources (y 5.55, h 1.15)
box(0.3, 5.50, 3.3, 1.30, "Synthetic auditd logs",
    "normal_week.log (206 events)\nincident.log (49 events)", face=AMBER)
box(4.35, 5.50, 3.3, 1.30, "Monitored file tree",
    "data/fim_root/ — 14 files\nPHI records + config", face=AMBER)
box(8.4, 5.50, 3.3, 1.30, "User directory",
    "data/users.json\n6 users, 1 terminated", face=AMBER)

# Row 2: ingestion (y 4.05, h 1.15)
box(0.3, 3.95, 3.3, 1.30, "Audit parser",
    "src/audit_parser.py\nSYSCALL / PATH / EXECVE /\nUSER_LOGIN → Events", face=LIGHT)
box(4.35, 3.95, 3.3, 1.30, "SHA-256 FIM",
    "src/fim.py\nbaseline.json\nmodified / added / deleted", face=LIGHT)
box(8.4, 3.95, 3.3, 1.30, "HIPAA mappings",
    "src/hipaa.py\n45 CFR 164 citations\nper detection rule", face=LIGHT)

# Row 3: rules engine (y 2.55, h 1.15)
box(2.2, 2.45, 7.6, 1.25, "Rules engine",
    "src/rules.py\nR1 after-hours  •  R2 bulk PHI read  •  R3 terminated user\n"
    "R4 failed-login burst  •  R5 FIM change  •  R6 PHI export tool", face=LIGHT_TEAL, edge=TEAL)

# Row 4: outputs (y 1.05, h 1.15)
box(0.3, 0.95, 3.3, 1.30, "SQLite triage queue",
    "data/alerts.db\nopen → investigating →\nresolved / false positive", face=LIGHT)
box(4.35, 0.95, 3.3, 1.30, "Reports",
    "src/reports.py\nJSON + Markdown\nreports/*.json / *.md", face=LIGHT)
box(8.4, 0.95, 3.3, 1.30, "Interfaces",
    "CLI (exit 0 / 1 / 2)\nStreamlit dashboard\napp.py", face=LIGHT)

arrow(1.95, 5.50, 1.95, 5.25)
arrow(6.0, 5.50, 6.0, 5.25)
arrow(10.05, 5.50, 10.05, 5.25)
arrow(1.95, 3.95, 4.4, 3.70)
arrow(6.0, 3.95, 6.0, 3.70)
arrow(10.05, 3.95, 7.6, 3.70)
arrow(4.4, 2.45, 1.95, 2.25)
arrow(6.0, 2.45, 6.0, 2.25)
arrow(7.6, 2.45, 10.05, 2.25)

ax.text(6, 0.55, "Alerts: Critical / High / Medium / Low  •  Synthetic lab data only — "
        "no real hosts, no real PHI, no compliance claim.",
        ha="center", va="center", fontsize=8.5, style="italic", color="#555555")

OUT.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUT, bbox_inches="tight", facecolor="white")
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
from PIL import Image  # noqa
print("size:", Image.open(OUT).size)
