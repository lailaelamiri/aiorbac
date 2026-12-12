"""Create article-vs-prototype benchmark figures from measured CSVs (no invented data)."""
import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

REFERENCE = {
    "depth": ([1, 2, 5, 10, 20, 50, 100],
              [0.0011, 0.0025, 0.0062, 0.0120, 0.0296, 0.109, 0.415]),
    "size": ([0, 100, 1000, 5000], [0.0065, 0.0294, 0.232, 2.60]),
}
CONFIG = {
    "depth": ("profondeur", "Profondeur de delegation"),
    "size": ("faits_sans_rapport", "Faits non pertinents"),
    "agents": ("agents", "Nombre d'agents"),
    "rules": ("regles", "Nombre de regles"),
}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("results_dir",type=Path)
    args=ap.parse_args()
    folder=args.results_dir
    for name,(xkey,xlabel) in CONFIG.items():
        path=folder/(name+".csv")
        if not path.exists():
            continue
        with path.open(encoding="utf-8",newline="") as f:
            rows=list(csv.DictReader(f))
        x=[int(r[xkey]) for r in rows]
        y=[float(r["moyenne_ms"]) for r in rows]
        fig,ax=plt.subplots(figsize=(8,5))
        ax.plot(x,y,marker="o",label="Prototype AI-OrBAC (Clingo)")
        if name in REFERENCE:
            arx,ary=REFERENCE[name]
            ax.plot(arx,ary,marker="s",label="Article v12 (autre protocole/materiel)")
            ax.set_yscale("log")
        ax.set_xlabel(xlabel)
        ax.set_ylabel("Latence moyenne (ms)")
        ax.set_title("AI-OrBAC : "+xlabel)
        ax.grid(alpha=.25)
        ax.legend()
        fig.tight_layout()
        fig.savefig(folder/(name+".png"),dpi=180)
        plt.close(fig)
    print("Figures in",folder)
if __name__=="__main__":
    main()
