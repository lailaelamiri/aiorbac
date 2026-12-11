"""Generateur de politiques Or-BAC et de demandes de test, avec un oracle independant.

L'oracle calcule la reponse attendue en Python pur (sans Clingo), directement
a partir de l'axiome de l'article. Moteur et oracle doivent toujours etre d'accord.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

ORG = "entreprise"
CONTEXTES = ["business_hours", "maintenance_window", "on_call"]


@dataclass
class Politique:
    employ: list = field(default_factory=list)      # (sujet, role)
    use: list = field(default_factory=list)         # (objet, vue)
    consider: list = field(default_factory=list)    # (action, activite)
    permission: list = field(default_factory=list)  # (role, vue, activite, contexte)

    def vers_lp(self) -> str:
        o = ORG
        lignes = [f"employ({o}, {s}, {r})." for s, r in self.employ]
        lignes += [f"use({o}, {x}, {v})." for x, v in self.use]
        lignes += [f"consider({o}, {x}, {a})." for x, a in self.consider]
        lignes += [f"permission({o}, {r}, {v}, {a}, {c})." for r, v, a, c in self.permission]
        return "\n".join(lignes) + "\n"

    def nb_regles(self) -> int:
        return len(self.permission)


def generer(n_sujets: int, seed: int = 0) -> Politique:
    rnd = random.Random(seed)
    roles = [f"role{i}" for i in range(max(3, n_sujets // 10))]
    vues = [f"vue{i}" for i in range(max(3, n_sujets // 20))]
    acts = [f"act{i}" for i in range(max(3, n_sujets // 30))]
    p = Politique()
    p.employ = [(f"s{i}", rnd.choice(roles)) for i in range(n_sujets)]
    p.use = [(f"o{i}", rnd.choice(vues)) for i in range(n_sujets)]
    p.consider = [(f"a{i}", acts[i % len(acts)]) for i in range(2 * len(acts))]
    p.permission = sorted({(rnd.choice(roles), rnd.choice(vues), rnd.choice(acts), rnd.choice(CONTEXTES))
                           for _ in range(2 * len(roles))})
    return p


def oracle(p: Politique, d: dict) -> bool:
    """Axiome Or-BAC, evalue directement."""
    roles = {r for s, r in p.employ if s == d["sujet"]}
    vues = {v for x, v in p.use if x == d["objet"]}
    acts = {a for x, a in p.consider if x == d["action"]}
    ctx = set(d["contextes"])
    return d["org"] == ORG and any(r in roles and v in vues and a in acts and c in ctx
                                   for r, v, a, c in p.permission)


def demandes(p: Politique, n: int, seed: int = 1) -> list[dict]:
    """Moitie des demandes construites a partir d'une permission (PERMIT possibles),
    moitie aleatoires (dont sujets, actions et objets inconnus)."""
    rnd = random.Random(seed)
    sujets = [s for s, _ in p.employ] + ["inconnu"]
    actions = [x for x, _ in p.consider] + ["action_inconnue"]
    objets = [x for x, _ in p.use] + ["objet_inconnu"]
    lot = []
    for _ in range(n):
        ctx = rnd.sample(CONTEXTES, rnd.randint(0, len(CONTEXTES)))
        if rnd.random() < 0.5 and p.permission:
            r, v, a, c = rnd.choice(p.permission)
            lot.append({"org": ORG,
                        "sujet": rnd.choice([s for s, x in p.employ if x == r] or sujets),
                        "action": rnd.choice([x for x, y in p.consider if y == a] or actions),
                        "objet": rnd.choice([x for x, y in p.use if y == v] or objets),
                        "contextes": ctx})
        else:
            lot.append({"org": ORG, "sujet": rnd.choice(sujets), "action": rnd.choice(actions),
                        "objet": rnd.choice(objets), "contextes": ctx})
    return lot
