"""Chargement cote a cote des deux moteurs, sans les modifier.

  - Or-BAC    : ..\\orbac\\engine.py  -> OrbacEngine
  - AI-OrBAC  : ..\\engine.py          -> AiOrbacEngine

Les deux fichiers s'appellent engine.py : on les charge par chemin, sous deux noms de
module distincts. La politique Or-BAC du lab est derivee automatiquement de lab.lp
(on ne garde que les 4 predicats de l'article, section 2), pour que les deux moteurs
jugent exactement la meme organisation.
"""
from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

ICI = Path(__file__).resolve().parent
DIR_L2 = Path(os.environ.get("AIORBAC_L2", ICI.parent)).resolve()
DIR_L1 = Path(os.environ.get("AIORBAC_L1") or next(
    (d for d in (DIR_L2 / "orbac", DIR_L2 / "livrable1_orbac") if (d / "engine.py").exists()),
    DIR_L2 / "orbac")).resolve()
POLITIQUE_L2 = DIR_L2 / "policies" / "lab.lp"
DIR_GENERE = ICI / "_genere"
POLITIQUE_L1 = DIR_GENERE / "orbac_lab.lp"
ORG = "lab"


def _charger(nom: str, chemin: Path):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_l2 = _charger("moteur_aiorbac_l2", DIR_L2 / "engine.py")
AiOrbacEngine = _l2.AiOrbacEngine
try:
    _l1 = _charger("moteur_orbac_l1", DIR_L1 / "engine.py")
    OrbacEngine = _l1.OrbacEngine
    ERREUR_L1 = None
except Exception as e:                       # moteur Or-BAC absent : le mode Or-BAC est desactive
    OrbacEngine, ERREUR_L1 = None, f"moteur Or-BAC introuvable dans {DIR_L1} ({e})"


def _sans_commentaires(texte: str) -> str:
    return re.sub(r"%[^\n]*", "", texte)


RE_FAIT_ORBAC = re.compile(r"(?<![\w])(?:employ|use|consider|permission)\s*\([^()]*\)\s*\.")


def politique_orbac_du_lab(source: Path | None = None, cible: Path | None = None) -> Path:
    """Ecrit la partie Or-BAC (employ, use, consider, permission) de la politique source."""
    source, cible = Path(source or POLITIQUE_L2), Path(cible or POLITIQUE_L1)
    faits = RE_FAIT_ORBAC.findall(_sans_commentaires(source.read_text(encoding="utf-8")))
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(
        f"% Genere automatiquement a partir de {source.name} (ne pas modifier a la main).\n"
        "% Seuls les 4 predicats Or-BAC de l'article (section 2) sont conserves.\n"
        + "\n".join(faits) + "\n", encoding="utf-8")
    return cible


def valeurs_politique(source: Path | None = None) -> dict:
    """Valeurs connues de la politique du lab, pour les listes de choix de la console."""
    return valeurs_politique_texte(Path(source or POLITIQUE_L2).read_text(encoding="utf-8"))


def valeurs_politique_texte(texte: str) -> dict:
    t = _sans_commentaires(texte)
    args = lambda pred, n: [[x.strip() for x in m.split(",")]          # noqa: E731
                            for m in re.findall(rf"(?<![\w]){pred}\s*\(([^()]*)\)\s*\.", t)
                            if len(m.split(",")) == n]
    uniq = lambda xs: sorted(dict.fromkeys(xs))                         # noqa: E731
    sources = uniq([a[0] for a in args("trusted", 1)])
    return {
        "humains": uniq([a[1] for a in args("employ", 3)]),
        "roles": {a[1]: a[2] for a in args("employ", 3)},
        "agents": uniq([a[1] for a in args("mandate", 6)] + [a[1] for a in args("mandate", 8)]),
        "mandats": [{"agent": a[1], "principal": a[2], "activite": a[3]} for a in args("mandate", 6)],
        "sources": sources + [s for s in ("external_source", "unknown_source") if s not in sources],
        "contextes": uniq([a[4] for a in args("permission", 5)]),
        "actions": uniq([a[1] for a in args("consider", 3)]),
        "objets": uniq([a[1] for a in args("use", 3)]),
    }
