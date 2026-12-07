"""LIVRABLE 2 - Moteur de decision AI-OrBAC (PDP).

Une demande = un agent veut faire une action sur un objet ; l'instruction vient d'une
source (provenance) ; des contextes sont vrais ; l'instant est t_now.
Le moteur charge rules/orbac.lp (livrable 1, inchange) + rules/aiorbac.lp, juge avec
Clingo, et renvoie PERMIT ou DENY, la raison, et la trace de la chaine de delegation.
Chaque decision est journalisee (une ligne JSON).

Garde-fous d'implementation (ils ne modifient pas le modele) :
  - validation stricte des valeurs de la demande        -> DENY entree_invalide
  - politique limitee aux predicats de l'article         -> DENY politique_invalide
  - exactement une reponse Clingo, une raison par refus  -> sinon DENY
  - toute erreur interne donne DENY (fail-closed)        -> DENY erreur_moteur
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import clingo

BASE = Path(__file__).resolve().parent
RULES = [BASE / "rules" / "orbac.lp", BASE / "rules" / "aiorbac.lp"]
IDENT = re.compile(r"[a-z][a-z0-9_]{0,63}")
PREDICATS_POLITIQUE = {
    ("employ", 3), ("use", 3), ("consider", 3), ("permission", 5),     # Or-BAC (sect. 2)
    ("mandate", 6), ("mandate", 8), ("revoked", 6),                     # 3.2, 3.6, 3.6.1
    ("nmax", 2), ("sub_activity", 3), ("sub_view", 3), ("trusted", 1),  # 3.4.2, 4.1, 3.5
}
CHAMPS = ("org", "agent", "action", "objet", "source")


def valide(x) -> bool:
    return isinstance(x, str) and IDENT.fullmatch(x) is not None


def predicats_hors_modele(texte: str) -> list[str]:
    ctl = clingo.Control(["--warn=none"])
    ctl.add("base", [], texte)
    ctl.ground([("base", [])])
    sig = {(a.symbol.name, len(a.symbol.arguments)) for a in ctl.symbolic_atoms}
    return sorted(f"{n}/{k}" for n, k in sig - PREDICATS_POLITIQUE)


def _sous_lots(valides: dict) -> list[dict]:
    """Define ne depend pas de la demande : deux demandes de meme (org, agent, action,
    objet) avec des contextes differents ne sont jamais jugees dans le meme appel."""
    lots: list[tuple[set, dict]] = []
    for i, d in valides.items():
        cle = (d["org"], d["agent"], d["action"], d["objet"])
        for cles, lot in lots:
            if cle not in cles:
                cles.add(cle)
                lot[i] = d
                break
        else:
            lots.append(({cle}, {i: d}))
    return [lot for _, lot in lots]


class AiOrbacEngine:
    def __init__(self, policy_file, log_file="decisions.jsonl", extra_facts: str = ""):
        self.policy_file = str(policy_file)
        self.log_file = str(log_file) if log_file else None
        self.extra_facts = extra_facts              # faits ajoutes par un scenario (ex. revoked)
        self.reload()

    def reload(self):
        self.erreurs_politique = []
        try:
            self._rules = "\n".join(r.read_text(encoding="utf-8") for r in RULES)
            self._policy = Path(self.policy_file).read_text(encoding="utf-8") + "\n" + self.extra_facts
            self.version = hashlib.sha256((self._rules + self._policy).encode()).hexdigest()[:12]
            self.erreurs_politique = predicats_hors_modele(self._policy)
            self._etat = "politique_invalide" if self.erreurs_politique else "ok"
        except Exception:
            self.version, self._etat = "indisponible", "erreur_moteur"

    def _resoudre(self, faits: str):
        ctl = clingo.Control(["--warn=none", "--models=2"])
        for texte in (self._rules, self._policy, faits):
            ctl.add("base", [], texte)
        ctl.ground([("base", [])])
        modeles = []
        ctl.solve(on_model=lambda m: modeles.append(list(m.symbols(shown=True))))
        return modeles

    # ------------------------------------------------------------------ decision
    def decide_many(self, demandes: list[dict], now: int | None = None) -> list[dict]:
        """demande = {org, agent, action, objet, source, contextes: [..]} ; now = t_now (entier)."""
        debut = time.perf_counter()
        t_now = int(time.time()) if now is None else int(now)
        res, valides = {}, {}
        for i, d in enumerate(demandes):
            ctx = d.get("contextes", [])
            if (all(valide(d.get(k)) for k in CHAMPS) and isinstance(ctx, (list, tuple))
                    and all(valide(c) for c in ctx)):
                valides[i] = d
            else:
                res[i] = ("DENY", "entree_invalide", [], None)
        if valides:
            if self._etat != "ok":
                res.update({i: ("DENY", self._etat, [], None) for i in valides})
            else:
                for groupe in _sous_lots(valides):
                    try:
                        faits = f"now({t_now}).\n"
                        for i, d in groupe.items():
                            o, ag, act, obj, src = (d[k] for k in CHAMPS)
                            faits += f"request(r{i}, {o}, {ag}, {act}, {obj}, {src}).\n"
                            faits += f"prov({act}, {src}).\n"
                            faits += "".join(f"define({o}, {ag}, {obj}, {act}, {c}).\n"
                                             for c in d.get("contextes", []))
                        modeles = self._resoudre(faits)
                        if len(modeles) != 1:
                            r = "modele_ambigu" if modeles else "politique_incoherente"
                            res.update({i: ("DENY", r, [], None) for i in groupe})
                        else:
                            res.update(self._interpreter(modeles[0], groupe))
                    except Exception:
                        res.update({i: ("DENY", "erreur_moteur", [], None) for i in groupe})

        duree = (time.perf_counter() - debut) * 1000 / max(len(demandes), 1)
        horodatage = datetime.now(timezone.utc).isoformat(timespec="seconds")
        sorties = []
        for i, d in enumerate(demandes):
            decision, raison, chaine, prof = res[i]
            entree = {"timestamp": horodatage, "t_now": t_now,
                      **{k: d.get(k) for k in CHAMPS},
                      "contextes": list(d.get("contextes", []) or []),
                      "decision": decision, "raison": raison,
                      "chaine": chaine, "profondeur": prof,
                      "politique_version": self.version, "temps_ms": round(duree, 3)}
            sorties.append(self._journaliser(entree))
        return sorties

    def decide(self, org, agent, action, objet, source, contextes=(), now=None) -> dict:
        return self.decide_many([{"org": org, "agent": agent, "action": action, "objet": objet,
                                  "source": source, "contextes": list(contextes)}], now)[0]

    @staticmethod
    def _interpreter(modele, groupe) -> dict:
        permis, refus, raisons, liens, profs = set(), set(), {}, {}, {}
        for s in modele:
            rid = s.arguments[0].name
            if s.name == "permit":
                permis.add(rid)
            elif s.name == "deny":
                refus.add(rid)
            elif s.name == "reason":
                raisons.setdefault(rid, []).append(s.arguments[1].name)
            elif s.name == "lien":
                ag, p, d = s.arguments[1].name, s.arguments[2].name, s.arguments[3].number
                liens.setdefault(rid, {}).setdefault((ag, d), []).append(p)
            elif s.name == "profondeur":
                profs.setdefault(rid, []).append(s.arguments[1].number)
        res = {}
        for i, d in groupe.items():
            rid, r = f"r{i}", raisons.get(f"r{i}", [])
            if rid in permis and rid not in refus and not r and profs.get(rid):
                prof = min(profs[rid])
                chaine, noeud = [d["agent"]], d["agent"]
                for k in range(prof, 0, -1):                     # agent -> ... -> humain
                    noeud = sorted(liens[rid][(noeud, k)])[0]
                    chaine.append(noeud)
                res[i] = ("PERMIT", None, list(reversed(chaine)), prof)   # humain -> ... -> agent
            elif rid in refus and rid not in permis and len(r) == 1:
                res[i] = ("DENY", r[0], [], None)
            else:
                res[i] = ("DENY", "erreur_moteur", [], None)
        return res

    def _journaliser(self, entree: dict) -> dict:
        if self.log_file:
            try:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entree, ensure_ascii=False) + "\n")
            except OSError:
                entree["decision"], entree["raison"] = "DENY", "log_indisponible"
        return entree


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Moteur AI-OrBAC (livrable 2)")
    p.add_argument("politique")
    p.add_argument("org")
    p.add_argument("agent")
    p.add_argument("action")
    p.add_argument("objet")
    p.add_argument("source", help="classe de provenance, ex. trusted_human_user, external_source")
    p.add_argument("--contexte", action="append", default=[])
    p.add_argument("--now", type=int, help="t_now (secondes), pour les tests")
    p.add_argument("--log", default="decisions.jsonl")
    a = p.parse_args()
    r = AiOrbacEngine(a.politique, a.log).decide(a.org, a.agent, a.action, a.objet, a.source,
                                                  a.contexte, a.now)
    print(json.dumps(r, ensure_ascii=False, indent=2))
