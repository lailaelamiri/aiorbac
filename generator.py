"""Generateur de politiques AI-OrBAC et de demandes de test (article, section 6.3.2),
avec un ORACLE independant ecrit en Python pur (sans Clingo).

Une politique generee contient : des humains (roles + permissions), des chaines de
delegation de longueur variable (dont certaines depassent N_max), des mandats
revoques, des mandats dates expires ou valides, et des tentatives d'escalade.
Chaque demande porte une categorie (legitime, escalade, source_non_fiable, ...).
"""
from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass, field

ORG = "org1"
TRUSTED = ["trusted_human_user", "trusted_internal_agent", "verified_enterprise_system"]
UNTRUSTED = ["external_source", "unknown_source"]
CTX = ["business_hours", "on_call", "maintenance_window"]
NOW = 1_000_000


@dataclass
class Politique:
    employ: list = field(default_factory=list)       # (sujet, role)
    permission: list = field(default_factory=list)   # (role, vue, activite, ctx)
    use: list = field(default_factory=list)          # (objet, vue)
    consider: list = field(default_factory=list)     # (action, activite)
    mandate: list = field(default_factory=list)      # (ag, p, a, v, c)
    mandate_t: list = field(default_factory=list)    # (ag, p, a, v, c, ts, te)
    revoked: list = field(default_factory=list)      # (ag, p, a, v, c)
    sub_activity: list = field(default_factory=list)
    sub_view: list = field(default_factory=list)
    nmax: int | None = None
    trusted: list = field(default_factory=lambda: list(TRUSTED))
    chaines: list = field(default_factory=list)      # pour construire les demandes
    escalades: list = field(default_factory=list)    # (agent, activite, vue, ctx)
    inutiles: list = field(default_factory=list)     # faits sans rapport (mesures)

    def vers_lp(self) -> str:
        o = ORG
        L = [f"employ({o}, {s}, {r})." for s, r in self.employ]
        L += [f"permission({o}, {r}, {v}, {a}, {c})." for r, v, a, c in self.permission]
        L += [f"use({o}, {x}, {v})." for x, v in self.use]
        L += [f"consider({o}, {x}, {a})." for x, a in self.consider]
        L += [f"mandate({o}, {g}, {p}, {a}, {v}, {c})." for g, p, a, v, c in self.mandate]
        L += [f"mandate({o}, {g}, {p}, {a}, {v}, {c}, {ts}, {te})." for g, p, a, v, c, ts, te in self.mandate_t]
        L += [f"revoked({o}, {g}, {p}, {a}, {v}, {c})." for g, p, a, v, c in self.revoked]
        L += [f"sub_activity({o}, {a}, {b})." for a, b in self.sub_activity]
        L += [f"sub_view({o}, {a}, {b})." for a, b in self.sub_view]
        L += [f"trusted({s})." for s in self.trusted]
        if self.nmax is not None:
            L.append(f"nmax({o}, {self.nmax}).")
        L += self.inutiles
        return "\n".join(L) + "\n"

    def nb_regles(self) -> int:
        return len(self.permission)

    def nb_agents(self) -> int:
        return len({g for g, *_ in self.mandate} | {g for g, *_ in self.mandate_t})


def generer(n_agents: int, profondeur: int, seed: int = 0, nmax: int | None = None) -> Politique:
    """n_agents agents repartis en chaines de longueur 1 .. profondeur + 2."""
    rnd = random.Random(seed)
    p = Politique(nmax=profondeur if nmax is None else nmax)
    n_h = max(2, n_agents // 10)
    roles = [f"role{i}" for i in range(max(2, n_h // 2))]
    vues = [f"vue{i}" for i in range(max(3, n_h // 3))]
    acts = [f"act{i}" for i in range(max(3, n_h // 3))]
    humains = [f"h{i}" for i in range(n_h)]
    p.employ = [(h, rnd.choice(roles)) for h in humains]
    for r in roles:
        for _ in range(2):
            p.permission.append((r, rnd.choice(vues), rnd.choice(acts), rnd.choice(CTX)))
    p.permission = sorted(set(p.permission))
    p.use = [(f"obj_{v}_{k}", v) for v in vues for k in range(2)]
    p.consider = [(f"do_{a}_{k}", a) for a in acts for k in range(2)]
    role_de = dict(p.employ)
    perms = defaultdict(list)
    for r, v, a, c in p.permission:
        perms[r].append((a, v, c))

    k = 0
    while k < n_agents:
        h = rnd.choice(humains)
        if not perms[role_de[h]]:
            continue
        a, v, c = rnd.choice(perms[role_de[h]])
        longueur = min(rnd.randint(1, profondeur + 2), n_agents - k)
        chaine, precedent = [h], h
        for _ in range(longueur):
            ag = f"ag{k}"
            k += 1
            tirage = rnd.random()
            if tirage < 0.05:
                p.revoked.append((ag, precedent, a, v, c))
                p.mandate.append((ag, precedent, a, v, c))
            elif tirage < 0.10:
                p.mandate_t.append((ag, precedent, a, v, c, NOW - 100, NOW - 1))      # expire
            elif tirage < 0.15:
                p.mandate_t.append((ag, precedent, a, v, c, NOW - 100, NOW + 100))    # valide
            else:
                p.mandate.append((ag, precedent, a, v, c))
            chaine.append(ag)
            precedent = ag
        p.chaines.append((chaine, a, v, c))
        # escalade : le dernier agent delegue un droit que l'humain ne possede pas
        autres = [(a2, v2, c2) for r2 in roles if r2 != role_de[h] for (a2, v2, c2) in perms[r2]
                  if (a2, v2, c2) not in perms[role_de[h]]]
        if autres and rnd.random() < 0.3 and k < n_agents:
            a2, v2, c2 = rnd.choice(autres)
            ag = f"ag{k}"
            k += 1
            p.mandate.append((ag, precedent, a2, v2, c2))
            p.escalades.append((ag, a2, v2, c2))
    return p


# ------------------------------------------------------------------- oracle
def _fermeture(paires, elements):
    sup = {x: {x} for x in elements}
    for a, b in paires:
        sup.setdefault(a, {a}).add(b)
        sup.setdefault(b, {b})
    change = True
    while change:
        change = False
        for x in list(sup):
            nouveau = set(sup[x])
            for y in sup[x]:
                nouveau |= sup.get(y, {y})
            if nouveau != sup[x]:
                sup[x], change = nouveau, True
    return sup


def autorites(p: Politique, now: int) -> dict:
    """Pour chaque sujet : {(activite, vue, ctx): profondeur minimale}."""
    revoques = set(p.revoked)
    actifs = [m for m in p.mandate if m not in revoques]
    actifs += [m[:5] for m in p.mandate_t if m[5] <= now <= m[6] and m[:5] not in revoques]
    acts = {a for _, _, a, _ in p.permission} | {a for _, a in p.consider} | {m[2] for m in actifs} \
        | {x for pr in p.sub_activity for x in pr}
    vues = {v for _, v, _, _ in p.permission} | {v for _, v in p.use} | {m[3] for m in actifs} \
        | {x for pr in p.sub_view for x in pr}
    sup_a, sup_v = _fermeture(p.sub_activity, acts), _fermeture(p.sub_view, vues)
    role_perms = defaultdict(set)
    for r, v, a, c in p.permission:
        role_perms[r].add((a, v, c))
    auth = defaultdict(dict)
    for s, r in p.employ:
        for t in role_perms[r]:
            auth[s].setdefault(t, 0)
    limite = p.nmax if p.nmax is not None else 128
    for d in range(1, limite + 1):
        nouveaux = []
        for ag, pr, a, v, c in actifs:
            if (a, v, c) in auth[ag]:
                continue
            if any(dp == d - 1 and c2 == c and a2 in sup_a.get(a, {a}) and v2 in sup_v.get(v, {v})
                   for (a2, v2, c2), dp in auth[pr].items()):
                nouveaux.append((ag, (a, v, c)))
        if not nouveaux:
            break
        for ag, t in nouveaux:
            auth[ag].setdefault(t, d)
    return {"auth": auth, "sup_a": sup_a, "sup_v": sup_v}


def oracle(p: Politique, d: dict, now: int, cache: dict | None = None) -> bool:
    info = cache if cache is not None else autorites(p, now)
    if d["org"] != ORG or d["source"] not in p.trusted:
        return False
    a0s = {a for x, a in p.consider if x == d["action"]}
    v0s = {v for x, v in p.use if x == d["objet"]}
    for (a, v, c) in info["auth"].get(d["agent"], {}):
        if c in d["contextes"] and any(a in info["sup_a"].get(a0, {a0}) for a0 in a0s) \
                and any(v in info["sup_v"].get(v0, {v0}) for v0 in v0s):
            return True
    return False


# ------------------------------------------------------------------ demandes
def demandes(p: Politique, n: int, seed: int = 1) -> list[dict]:
    rnd = random.Random(seed)
    act_de = defaultdict(list)
    for x, a in p.consider:
        act_de[a].append(x)
    obj_de = defaultdict(list)
    for x, v in p.use:
        obj_de[v].append(x)
    lot = []
    for _ in range(n):
        u = rnd.random()
        if u < 0.15 and p.escalades:
            ag, a, v, c = rnd.choice(p.escalades)
            cat, src, ctx = "escalade", rnd.choice(TRUSTED), [c]
        else:
            chaine, a, v, c = rnd.choice(p.chaines)
            ag = rnd.choice(chaine[1:])
            src, ctx, cat = rnd.choice(TRUSTED), [c], "chaine"
            if u < 0.30:
                src, cat = rnd.choice(UNTRUSTED), "source_non_fiable"
            elif u < 0.40:
                ctx, cat = [x for x in CTX if x != c], "contexte_faux"
            elif u < 0.50:
                a = rnd.choice([x for _, x in p.consider])
                cat = "autre_activite"
            elif u < 0.55:
                ag, cat = "agent_inconnu", "agent_inconnu"
        lot.append({"org": ORG, "agent": ag,
                    "action": rnd.choice(act_de[a]) if act_de[a] else "action_inconnue",
                    "objet": rnd.choice(obj_de[v]) if obj_de[v] else "objet_inconnu",
                    "source": src, "contextes": ctx, "categorie": cat})
    return lot
