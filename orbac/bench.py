"""Mesures du livrable 1 : exactitude (vs oracle) et temps de decision selon la taille.

Protocole (inspire de l'article, section 6.5) : echauffement, puis 200 decisions
mesurees une par une ; moyenne, mediane, p95, maximum.
"""
from __future__ import annotations

import csv
import statistics
import sys
import tempfile
from pathlib import Path

from engine import OrbacEngine
from generator import demandes, generer, oracle


def mesurer(n_sujets: int, n: int = 200, seed: int = 0) -> dict:
    p = generer(n_sujets, seed)
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "p.lp"
        f.write_text(p.vers_lp(), encoding="utf-8")
        m = OrbacEngine(f, log_file=None)
        lot = demandes(p, n, seed + 1)
        m.decide_many(lot[:1])                                   # echauffement
        temps, ok, viol, permis = [], 0, 0, 0
        for d in lot:
            r = m.decide_many([d])[0]
            attendu, obtenu = oracle(p, d), r["decision"] == "PERMIT"
            temps.append(r["temps_ms"])
            ok += attendu == obtenu
            viol += obtenu and not attendu
            permis += obtenu
    temps.sort()
    return {"sujets": n_sujets, "regles": p.nb_regles(), "faits": len(p.vers_lp().splitlines()),
            "demandes": n, "permit": permis, "taux_correct_pct": round(100 * ok / n, 2),
            "violations": viol, "moyen_ms": round(statistics.mean(temps), 2),
            "median_ms": round(statistics.median(temps), 2),
            "p95_ms": round(temps[int(0.95 * (n - 1))], 2), "max_ms": round(temps[-1], 2)}


def lancer(tailles=(10, 100, 1000, 5000), sortie="resultats_bench_livrable1.csv"):
    lignes = [mesurer(t) for t in tailles]
    with open(sortie, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(lignes[0]))
        w.writeheader()
        w.writerows(lignes)
    print(" | ".join(lignes[0]))
    for l in lignes:
        print(" | ".join(str(v) for v in l.values()))
    return lignes


if __name__ == "__main__":
    lancer(sortie=sys.argv[1] if len(sys.argv) > 1 else "resultats_bench_livrable1.csv")
