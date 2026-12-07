"""Mesures du livrable 2, alignees sur l'article (section 6) et sur la demande des encadrants.

  A. Validation a grande echelle (6.3.2) : 10 a 10 000 agents, profondeur 1 a 20,
     1 000 demandes par configuration ; exactitude vs oracle, violations, et verification
     du CONFINEMENT sur chaque trace de PERMIT.
  B. Latence selon la profondeur (6.5, tableau 3) : 1, 2, 5, 10, 20, 50, 100.
  C. Latence selon la taille de la politique (6.5, tableau 4) : 0, 100, 1 000, 5 000 faits
     sans rapport, profondeur 5.
  D. Latence selon le nombre d'agents (demande des encadrants) : 10 a 10 000, profondeur 5.
  E. Latence selon le nombre de regles (demande des encadrants) : 10 a 10 000 permissions.
Protocole de latence (6.5) : echauffement, puis N decisions mesurees une par une ;
moyenne, mediane, p95, maximum.
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from engine import AiOrbacEngine
from generator import NOW, ORG, Politique, autorites, demandes, generer, oracle


def _moteur(p: Politique, tmp: Path) -> AiOrbacEngine:
    f = tmp / "p.lp"
    f.write_text(p.vers_lp(), encoding="utf-8")
    m = AiOrbacEngine(f, log_file=None)
    assert m._etat == "ok", m.erreurs_politique
    return m


def confinement_ok(p: Politique, d: dict, chaine: list, info: dict) -> bool:
    """La trace d'un PERMIT respecte le confinement (theoreme 1) :
    racine humaine qui detient le droit, chaque maillon = mandat actif, longueur <= N_max."""
    if not chaine or chaine[-1] != d["agent"]:
        return False
    if len(chaine) - 1 > (p.nmax if p.nmax is not None else 128):
        return False
    racine = chaine[0]
    if racine not in dict(p.employ):
        return False
    actifs = {(g, pr) for g, pr, *_ in p.mandate if (g, pr, *_) not in p.revoked}
    actifs |= {(g, pr) for g, pr, a, v, c, ts, te in p.mandate_t if ts <= NOW <= te}
    if any((chaine[i + 1], chaine[i]) not in actifs for i in range(len(chaine) - 1)):
        return False
    # La racine humaine detient PAR SON ROLE (profondeur 0) une autorite qui inclut
    # l'activite et la vue demandees, dans un contexte vrai : Auth_D(agent) est inclus dans Auth(racine).
    a0s = {a for x, a in p.consider if x == d["action"]}
    v0s = {v for x, v in p.use if x == d["objet"]}
    return any(dp == 0 and c in d["contextes"]
               and any(a in info["sup_a"].get(a0, {a0}) for a0 in a0s)
               and any(v in info["sup_v"].get(v0, {v0}) for v0 in v0s)
               for (a, v, c), dp in info["auth"].get(racine, {}).items())


def validation(agents=(10, 100, 1000, 10000), profondeurs=(1, 5, 10, 20), n=1000):
    lignes = []
    for na in agents:
        for dp in profondeurs:
            p = generer(na, dp, seed=na + dp)
            with tempfile.TemporaryDirectory() as t:
                m = _moteur(p, Path(t))
                lot = demandes(p, n, seed=dp)
                t0 = time.perf_counter()
                res = m.decide_many(lot, now=NOW)
                duree = time.perf_counter() - t0
            info = autorites(p, NOW)
            ok = viol = conf_viol = 0
            par_cat = Counter()
            viol_cat = Counter()
            for d, r in zip(lot, res):
                attendu, obtenu = oracle(p, d, NOW, info), r["decision"] == "PERMIT"
                ok += attendu == obtenu
                par_cat[d["categorie"]] += 1
                if obtenu and not attendu:
                    viol += 1
                    viol_cat[d["categorie"]] += 1
                if obtenu and not confinement_ok(p, d, r["chaine"], info):
                    conf_viol += 1
            raisons = Counter(r["raison"] or "PERMIT" for r in res)
            lignes.append({"agents": p.nb_agents(), "profondeur_max": dp, "regles": p.nb_regles(),
                           "demandes": n, "permit": raisons["PERMIT"],
                           "taux_correct_pct": round(100 * ok / n, 2), "violations": viol,
                           "violations_confinement": conf_viol,
                           "escalade": raisons["delegant_sans_droit"],
                           "source_non_fiable": raisons["source_non_fiable"],
                           "revoque": raisons["mandat_revoque"],
                           "profondeur_depassee": raisons["profondeur_depassee"],
                           "duree_lot_s": round(duree, 2)})
            print(lignes[-1], flush=True)
    return lignes


def _chaine_lineaire(profondeur: int, inutiles: int = 0, agents_suppl: int = 0,
                     regles_suppl: int = 0) -> Politique:
    p = Politique(nmax=None)                     # pas de N_max : plafond technique 128
    p.employ = [("h0", "r0")]
    p.permission = [("r0", "v0", "a0", "ctx")]
    p.use = [("o0", "v0")]
    p.consider = [("x0", "a0")]
    prec = "h0"
    for k in range(profondeur):
        p.mandate.append((f"ag{k}", prec, "a0", "v0", "ctx"))
        prec = f"ag{k}"
    for k in range(agents_suppl):                # autres agents, en chaines de 5
        base = "h0" if k % 5 == 0 else f"x{k - 1}"
        p.mandate.append((f"x{k}", base, "a0", "v0", "ctx"))
    for k in range(regles_suppl):
        p.permission.append((f"rr{k}", f"vv{k % 50}", f"aa{k % 50}", "ctx"))
    p.inutiles = [f"use({ORG}, u{k}, uv{k})." for k in range(inutiles)]
    p.chaines = [(["h0"] + [f"ag{k}" for k in range(profondeur)], "a0", "v0", "ctx")]
    return p


def _latence(p: Politique, agent: str, n: int = 200) -> dict:
    with tempfile.TemporaryDirectory() as t:
        m = _moteur(p, Path(t))
        d = {"org": ORG, "agent": agent, "action": "x0", "objet": "o0",
             "source": "trusted_internal_agent", "contextes": ["ctx"]}
        r = m.decide_many([d], now=NOW)[0]                       # echauffement
        assert r["decision"] == "PERMIT", r
        temps = sorted(m.decide_many([d], now=NOW)[0]["temps_ms"] for _ in range(n))
    return {"moyenne_ms": round(statistics.mean(temps), 3), "mediane_ms": round(statistics.median(temps), 3),
            "p95_ms": round(temps[int(0.95 * (n - 1))], 3), "max_ms": round(temps[-1], 3)}


def latence_profondeur(profs=(1, 2, 5, 10, 20, 50, 100)):
    return [{"profondeur": d, **_latence(_chaine_lineaire(d), f"ag{d - 1}")} for d in profs]


def latence_taille(tailles=(0, 100, 1000, 5000)):
    return [{"faits_sans_rapport": t, **_latence(_chaine_lineaire(5, inutiles=t), "ag4")} for t in tailles]


def latence_agents(nbs=(10, 100, 1000, 10000)):
    return [{"agents": n, **_latence(_chaine_lineaire(5, agents_suppl=max(0, n - 5)), "ag4", 100)}
            for n in nbs]


def latence_regles(nbs=(10, 100, 1000, 10000)):
    return [{"regles": n, **_latence(_chaine_lineaire(5, regles_suppl=max(0, n - 1)), "ag4", 100)}
            for n in nbs]


def _csv(nom, lignes):
    with open(nom, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(lignes[0]))
        w.writeheader()
        w.writerows(lignes)


if __name__ == "__main__":
    dossier = Path(sys.argv[1] if len(sys.argv) > 1 else "resultats")
    dossier.mkdir(exist_ok=True)
    tout = {}
    for nom, fn in [("A_validation", validation), ("B_latence_profondeur", latence_profondeur),
                    ("C_latence_taille_politique", latence_taille), ("D_latence_agents", latence_agents),
                    ("E_latence_regles", latence_regles)]:
        print(f"== {nom}", flush=True)
        tout[nom] = fn()
        _csv(dossier / f"{nom}.csv", tout[nom])
        if nom != "A_validation":
            for l in tout[nom]:
                print(l, flush=True)
    (dossier / "resultats.json").write_text(json.dumps(tout, indent=2), encoding="utf-8")
