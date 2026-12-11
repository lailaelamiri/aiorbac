"""Magasin central de la politique (PAP) : copie de travail de lab.lp dans SYSVOL.

  \\\\entreprise.local\\SYSVOL\\entreprise.local\\aiorbac\\
      lab_actif.lp          politique active, lue par toutes les consoles (DC01, PC-WIN01)
      historique\\           versions precedentes (une copie par enregistrement)
      modifications.jsonl   qui a modifie quoi, quand, avec quel commentaire

SYSVOL est lisible par tous les utilisateurs du domaine et modifiable seulement par les
administrateurs : c'est Windows qui decide qui peut enregistrer, pas la console.
Le fichier livre (..\\policies\\lab.lp) n'est jamais modifie ; il sert d'original a restaurer.
Si le magasin central est injoignable, la console utilise lab.lp en lecture seule.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import clingo

import engines

NOM_ACTIF = "lab_actif.lp"


def dossier_sysvol_par_defaut() -> str | None:
    dom = os.environ.get("USERDNSDOMAIN")
    if not dom:
        return None
    dom = dom.lower()
    return rf"\\{dom}\SYSVOL\{dom}\aiorbac"


def sha(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()[:12]


class MagasinPolitique:
    def __init__(self, dossier: str | os.PathLike | None = None, original: Path | None = None):
        d = dossier if dossier is not None else (os.environ.get("AIORBAC_STORE") or dossier_sysvol_par_defaut())
        self.dossier = Path(d) if d else None
        self.original = Path(original or engines.POLITIQUE_L2)
        self.mode, self.raison = "local", "aucun magasin central configure"
        self.initialiser()

    # ---- etat ----------------------------------------------------------------------
    @property
    def fichier_actif(self) -> Path | None:
        return self.dossier / NOM_ACTIF if self.dossier else None

    def peut_ecrire(self) -> bool:
        """Essai reel d'ecriture : ce sont les ACL de Windows qui repondent."""
        if not self.dossier:
            return False
        test = self.dossier / f".test_ecriture_{uuid.uuid4().hex}"
        try:
            test.write_text("x", encoding="utf-8")
            test.unlink()
            return True
        except OSError:
            return False

    def initialiser(self):
        if not self.dossier:
            return
        try:
            if self.fichier_actif.exists():
                self.mode, self.raison = "central", f"politique centrale {self.fichier_actif}"
                return
            # Premiere utilisation : seul un compte autorise a ecrire peut creer le magasin.
            self.dossier.mkdir(parents=True, exist_ok=True)
            (self.dossier / "historique").mkdir(exist_ok=True)
            if not self.peut_ecrire():
                raise PermissionError("ecriture refusee")
            self.fichier_actif.write_text(self.original.read_text(encoding="utf-8"), encoding="utf-8")
            self._tracer("creation", "copie de travail creee a partir de lab.lp livre",
                         sha(self.lire()))
            self.mode, self.raison = "central", f"politique centrale creee : {self.fichier_actif}"
        except OSError as e:
            self.mode = "local"
            self.raison = (f"magasin central indisponible ({self.dossier} : {e.__class__.__name__}) ; "
                           "lab.lp livre utilise en lecture seule")

    def chemin_actif(self) -> Path:
        if self.mode == "central":
            try:
                if self.fichier_actif.exists():
                    return self.fichier_actif
            except OSError:
                pass
        return self.original

    def lire(self) -> str:
        return self.chemin_actif().read_text(encoding="utf-8")

    def modifiable(self) -> bool:
        """Droit d'ecriture de la session (ACL Windows), reverifie au plus une fois par minute
        pour ne pas ecrire un fichier de test dans SYSVOL a chaque requete."""
        if self.mode != "central":
            return False
        maintenant = time.monotonic()
        cache = getattr(self, "_droit_ecriture", None)
        if cache is None or maintenant - cache[1] > 60:
            self._droit_ecriture = (self.peut_ecrire(), maintenant)
        return self._droit_ecriture[0]

    # ---- ecriture --------------------------------------------------------------------
    def enregistrer(self, texte: str, auteur: str, commentaire: str = "") -> dict:
        if self.mode != "central" or not self.peut_ecrire():
            raise PermissionError("cette session n'a pas le droit d'ecrire la politique centrale")
        ancien = self.lire()
        horo = time.strftime("%Y%m%d-%H%M%S")
        compte = re.sub(r"[^a-z0-9_.-]", "_", auteur.lower())
        sauvegarde = self.dossier / "historique" / f"lab_{horo}_{compte}.lp"
        sauvegarde.parent.mkdir(exist_ok=True)
        sauvegarde.write_text(ancien, encoding="utf-8")
        tmp = self.dossier / f".{NOM_ACTIF}.{uuid.uuid4().hex}.tmp"
        tmp.write_text(texte, encoding="utf-8")
        os.replace(tmp, self.fichier_actif)
        entree = self._tracer("modification", commentaire, sha(texte), auteur=auteur,
                              precedente=sauvegarde.name, sha_precedente=sha(ancien))
        return entree

    def restaurer(self, nom: str, auteur: str) -> dict:
        if nom == "original":
            texte, origine = self.original.read_text(encoding="utf-8"), "lab.lp livre"
        else:
            if not re.fullmatch(r"lab_[0-9]{8}-[0-9]{6}_[a-z0-9_.-]+\.lp", nom):
                raise ValueError("nom de version invalide")
            texte, origine = (self.dossier / "historique" / nom).read_text(encoding="utf-8"), nom
        return self.enregistrer(texte, auteur, f"restauration de {origine}")

    def _tracer(self, evenement: str, commentaire: str, empreinte: str, **extra) -> dict:
        entree = {"horodatage": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "evenement": evenement, "commentaire": commentaire, "sha": empreinte, **extra}
        try:
            with open(self.dossier / "modifications.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(entree, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return entree

    def historique(self) -> list[dict]:
        if self.mode != "central":
            return []
        try:
            lignes = (self.dossier / "modifications.jsonl").read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out = []
        for l in reversed(lignes[-50:]):
            try:
                out.append(json.loads(l))
            except json.JSONDecodeError:
                pass
        return out


# ---- Validation d'une proposition -----------------------------------------------------
def valider(texte: str) -> dict:
    """Syntaxe Clingo, predicats limites a ceux de l'article, et moteur capable de juger."""
    erreurs, messages = [], []
    ctl = clingo.Control(["--warn=none"], logger=lambda code, msg: messages.append(msg.strip()))
    try:
        ctl.add("base", [], texte)
        ctl.ground([("base", [])])
    except RuntimeError:
        erreurs += [f"syntaxe : {m}" for m in messages] or ["syntaxe : la politique ne se lit pas"]
        return {"ok": False, "erreurs": erreurs, "avertissements": []}
    hors = engines._l2.predicats_hors_modele(texte)
    if hors:
        erreurs.append("predicats hors du modele de l'article : " + ", ".join(hors))
    av = []
    if not re.search(r"(?<![\w])employ\s*\(", texte):
        av.append("aucun employ : aucun humain n'a de role, tout sera refuse")
    if not erreurs:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "proposition.lp"
            p.write_text(texte, encoding="utf-8")
            m = engines.AiOrbacEngine(p, None)
            r = m.decide(engines.ORG, "verification", "verification", "verification", "verification", [])
            if r["raison"] in ("politique_invalide", "politique_incoherente", "modele_ambigu", "erreur_moteur"):
                erreurs.append(f"le moteur AI-OrBAC ne peut pas juger avec cette politique ({r['raison']})")
    return {"ok": not erreurs, "erreurs": erreurs, "avertissements": av}


def _matrice(texte: str) -> dict:
    """Decisions des deux moteurs pour toutes les combinaisons connues de la politique."""
    v = engines.valeurs_politique_texte(texte)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "politique.lp"
        p.write_text(texte, encoding="utf-8")
        l2 = engines.AiOrbacEngine(p, None)
        actions = [(a, o) for a in v["actions"] for o in v["objets"]]
        sujets = sorted(set(v["humains"]) | set(v["agents"]))
        demandes = [{"org": engines.ORG, "agent": s, "action": a, "objet": o,
                     "source": "trusted_human_user", "contextes": v["contextes"][:1]}
                    for s in sujets for a, o in actions]
        res = {}
        for d_, r in zip(demandes, l2.decide_many(demandes) if demandes else []):
            res[("AI-OrBAC", d_["agent"], d_["action"], d_["objet"])] = (r["decision"], r["raison"])
        if engines.OrbacEngine:
            p1 = Path(d) / "orbac.lp"
            engines.politique_orbac_du_lab(p, p1)
            l1 = engines.OrbacEngine(p1, None)
            dem1 = [{"org": engines.ORG, "sujet": s, "action": a, "objet": o, "contextes": v["contextes"][:1]}
                    for s in sujets for a, o in actions]
            for d_, r in zip(dem1, l1.decide_many(dem1) if dem1 else []):
                res[("Or-BAC", d_["sujet"], d_["action"], d_["objet"])] = (r["decision"], r["raison"])
    return res


def impact(texte_actuel: str, texte_propose: str) -> dict:
    """Liste des decisions qui changent si la proposition est enregistree."""
    avant, apres = _matrice(texte_actuel), _matrice(texte_propose)
    changements = []
    for cle in sorted(set(avant) | set(apres)):
        a, b = avant.get(cle, ("absent", None)), apres.get(cle, ("absent", None))
        # Un demandeur absent d'une version est refuse par defaut : seul un vrai changement compte.
        if (a[0] == "absent" and b[0] == "DENY") or (b[0] == "absent" and a[0] == "DENY"):
            continue
        if a != b:
            changements.append({"moteur": cle[0], "demandeur": cle[1], "action": cle[2], "objet": cle[3],
                                "avant": a[0], "raison_avant": a[1], "apres": b[0], "raison_apres": b[1]})
    return {"combinaisons": len(set(avant) | set(apres)), "changements": changements}


def graphe(texte: str) -> dict:
    """Noeuds (humains, agents) et aretes (mandats) de la politique, pour le dessin."""
    t = engines._sans_commentaires(texte)
    faits = lambda pred: [[x.strip() for x in m.split(",")]                      # noqa: E731
                          for m in re.findall(rf"(?<![\w]){pred}\s*\(([^()]*)\)\s*\.", t)]
    noeuds, aretes = {}, []
    for a in faits("employ"):
        if len(a) == 3:
            noeuds[a[1]] = {"id": a[1], "type": "humain", "role": a[2]}
    revoques = {tuple(a[1:6]) for a in faits("revoked") if len(a) == 6}
    for a in faits("mandate"):
        if len(a) in (6, 8):
            ag, pr = a[1], a[2]
            noeuds.setdefault(ag, {"id": ag, "type": "agent"})
            noeuds.setdefault(pr, {"id": pr, "type": "agent"})
            aretes.append({"de": pr, "vers": ag, "activite": a[3], "vue": a[4], "contexte": a[5],
                           "date": a[6:8] if len(a) == 8 else None,
                           "revoque": (ag, pr, a[3], a[4], a[5]) in revoques})
    nmax = [a[1] for a in faits("nmax") if len(a) == 2]
    # Profondeur de chaque noeud : 0 pour un humain, +1 par mandat (plus court chemin).
    prof = {n: 0 for n, x in noeuds.items() if x["type"] == "humain"}
    for _ in range(len(noeuds) + 1):
        for e in aretes:
            if e["de"] in prof and prof.get(e["vers"], 10**9) > prof[e["de"]] + 1:
                prof[e["vers"]] = prof[e["de"]] + 1
    for n in noeuds.values():
        n["profondeur"] = prof.get(n["id"])
    return {"noeuds": list(noeuds.values()), "aretes": aretes, "nmax": nmax[0] if nmax else None}
