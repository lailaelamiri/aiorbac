"""LIVRABLE 1 - Moteur de decision Or-BAC (PDP).

Recoit une demande (sujet, action, objet, contextes vrais), applique l'axiome Or-BAC
de l'article (section 2) avec Clingo, et renvoie PERMIT ou DENY avec la raison.
Chaque decision est journalisee (une ligne JSON par decision).

Garde-fous d'implementation (ils ne modifient pas le modele) :
  - validation stricte des valeurs de la demande        -> DENY entree_invalide
  - politique limitee aux 4 predicats de l'article       -> DENY politique_invalide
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
RULES = BASE / "rules" / "orbac.lp"
IDENT = re.compile(r"[a-z][a-z0-9_]{0,63}")          # utilise avec fullmatch
PREDICATS_POLITIQUE = {("employ", 3), ("use", 3), ("consider", 3), ("permission", 5)}


def valide(valeur) -> bool:
    return isinstance(valeur, str) and IDENT.fullmatch(valeur) is not None


def predicats_hors_modele(policy_text: str) -> list[str]:
    """Predicats de la politique qui ne sont pas ceux de l'article (faute de frappe, arite)."""
    ctl = clingo.Control(["--warn=none"])
    ctl.add("base", [], policy_text)
    ctl.ground([("base", [])])
    sig = {(a.symbol.name, len(a.symbol.arguments)) for a in ctl.symbolic_atoms}
    return sorted(f"{n}/{k}" for n, k in sig - PREDICATS_POLITIQUE)


def _sous_lots(valides: dict) -> list[dict]:
    """Repartit les demandes en sous-lots ou chaque (org, sujet, action, objet) est unique."""
    lots: list[tuple[set, dict]] = []
    for i, d in valides.items():
        cle = (d["org"], d["sujet"], d["action"], d["objet"])
        for cles, lot in lots:
            if cle not in cles:
                cles.add(cle)
                lot[i] = d
                break
        else:
            lots.append(({cle}, {i: d}))
    return [lot for _, lot in lots]


class OrbacEngine:
    def __init__(self, policy_file, log_file="decisions.jsonl"):
        self.policy_file = str(policy_file)
        self.log_file = str(log_file) if log_file else None
        self.reload()

    def reload(self):
        """Charge regles + politique une fois. Une politique hors modele n'est jamais utilisee."""
        self.erreurs_politique = []
        try:
            self._rules = RULES.read_text(encoding="utf-8")
            self._policy = Path(self.policy_file).read_text(encoding="utf-8")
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

    def decide_many(self, demandes: list[dict]) -> list[dict]:
        """demande = {org, sujet, action, objet, contextes: [..]}"""
        debut = time.perf_counter()
        res = {}
        valides = {}
        for i, d in enumerate(demandes):
            champs = [d.get(k) for k in ("org", "sujet", "action", "objet")]
            ctx = d.get("contextes", [])
            if all(valide(x) for x in champs) and isinstance(ctx, (list, tuple)) and all(valide(c) for c in ctx):
                valides[i] = d
            else:
                res[i] = ("DENY", "entree_invalide")
        if valides:
            if self._etat != "ok":
                res.update({i: ("DENY", self._etat) for i in valides})
            else:
                # Define(org, s, o, a, c) ne depend pas de la demande (article, section 2) :
                # deux demandes avec le meme (org, sujet, action, objet) mais des contextes
                # differents ne doivent jamais etre jugees dans le meme appel a Clingo.
                for groupe in _sous_lots(valides):
                    try:
                        faits = ""
                        for i, d in groupe.items():
                            faits += f"request(r{i}, {d['org']}, {d['sujet']}, {d['action']}, {d['objet']}).\n"
                            faits += "".join(
                                f"define({d['org']}, {d['sujet']}, {d['objet']}, {d['action']}, {c}).\n"
                                for c in d.get("contextes", []))
                        modeles = self._resoudre(faits)
                        if len(modeles) != 1:
                            r = "modele_ambigu" if modeles else "politique_incoherente"
                            res.update({i: ("DENY", r) for i in groupe})
                        else:
                            res.update(self._interpreter(modeles[0], groupe))
                    except Exception:
                        res.update({i: ("DENY", "erreur_moteur") for i in groupe})

        duree = (time.perf_counter() - debut) * 1000 / max(len(demandes), 1)
        horodatage = datetime.now(timezone.utc).isoformat(timespec="seconds")
        sorties = []
        for i, d in enumerate(demandes):
            decision, raison = res[i]
            entree = {"timestamp": horodatage,
                      "org": d.get("org"), "sujet": d.get("sujet"),
                      "action": d.get("action"), "objet": d.get("objet"),
                      "contextes": list(d.get("contextes", []) or []),
                      "decision": decision, "raison": raison,
                      "politique_version": self.version, "temps_ms": round(duree, 3)}
            sorties.append(self._journaliser(entree))
        return sorties

    def decide(self, org, sujet, action, objet, contextes=()) -> dict:
        return self.decide_many([{"org": org, "sujet": sujet, "action": action,
                                  "objet": objet, "contextes": list(contextes)}])[0]

    @staticmethod
    def _interpreter(modele, valides) -> dict:
        permis, refus, raisons = set(), set(), {}
        for s in modele:
            rid = s.arguments[0].name
            if s.name == "permit":
                permis.add(rid)
            elif s.name == "deny":
                refus.add(rid)
            elif s.name == "reason":
                raisons.setdefault(rid, []).append(s.arguments[1].name)
        res = {}
        for i in valides:
            rid, r = f"r{i}", raisons.get(f"r{i}", [])
            if rid in permis and rid not in refus and not r:
                res[i] = ("PERMIT", None)
            elif rid in refus and rid not in permis and len(r) == 1:
                res[i] = ("DENY", r[0])
            else:
                res[i] = ("DENY", "erreur_moteur")       # incoherence : jamais PERMIT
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
    p = argparse.ArgumentParser(description="Moteur Or-BAC (livrable 1)")
    p.add_argument("politique")
    p.add_argument("org")
    p.add_argument("sujet")
    p.add_argument("action")
    p.add_argument("objet")
    p.add_argument("--contexte", action="append", default=[], help="contexte vrai (repetable)")
    p.add_argument("--log", default="decisions.jsonl")
    a = p.parse_args()
    r = OrbacEngine(a.politique, a.log).decide(a.org, a.sujet, a.action, a.objet, a.contexte)
    print(json.dumps(r, ensure_ascii=False, indent=2))
