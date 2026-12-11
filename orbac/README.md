# Livrable 1 — Moteur Or-BAC (Python + Clingo)

Implémente l'axiome Or-BAC de l'article (section 2), une seule organisation, et rien d'autre :

    Permission(org,r,v,a,c) ∧ Employ(org,s,r) ∧ Use(org,o,v) ∧ Consider(org,α,a) ∧ Define(org,s,o,α,c) → Is_permitted(s,o,α)

## Installation
    pip install -r requirements.txt

## Arborescence
| Fichier | Rôle |
|---|---|
| rules/orbac.lp | Règles du modèle (axiome + raison du refus). Identique pour toute entreprise. |
| policies/demo.lp | Politique d'exemple (faits de l'article §4.1) : employ, use, consider, permission. |
| engine.py | Moteur : validation des entrées, appel Clingo, décision PERMIT/DENY, journal JSONL. |
| generator.py | Générateur de politiques et de demandes + oracle Python indépendant. |
| bench.py | Mesures (10 à 5000 sujets) → resultats_bench_livrable1.csv |
| tests/ | 26 tests (pytest). |

## Utilisation
    python engine.py policies/demo.lp entreprise alice query_supplier vendor_db --contexte business_hours
    python engine.py policies/demo.lp entreprise bob query_supplier vendor_db --contexte business_hours   # DENY pas_de_permission
    python -m pytest -q
    python bench.py

Les contextes sont fournis comme faits (`Define`) par l'appelant ; le moteur ne les calcule pas.

## Journal (decisions.jsonl)
Une ligne JSON par décision : timestamp, org, sujet, action, objet, contextes, decision, raison, politique_version, temps_ms.
Raisons possibles : sujet_sans_role, pas_de_permission, contexte_faux, entree_invalide, politique_invalide,
modele_ambigu, politique_incoherente, erreur_moteur, log_indisponible.
