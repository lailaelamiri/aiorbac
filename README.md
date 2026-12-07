# Livrable 2 — Moteur AI-OrBAC (Python + Clingo)

Ajoute au livrable 1 les mécanismes de la section 3 de l'article : Mandate (3.2), non-amplification (3.3),
chaînes de délégation et N_max (3.4), traçabilité de la chaîne (3.4.4), provenance Prov/Trusted (3.5),
révocation Revoked et temporal folding (3.6, 3.6.1). Une seule organisation.

## Installation
    pip install -r requirements.txt

## Arborescence
| Fichier | Rôle |
|---|---|
| rules/orbac.lp | Axiome Or-BAC (copie du livrable 1). |
| rules/aiorbac.lp | Délégation, confinement, profondeur, provenance, révocation, raison du refus, trace. |
| policies/procurement.lp | Scénario de l'article §4 (Alice, ProcurementCoordinator, SupplierDiscovery…). |
| policies/lab.lp | Politique du lab Proxmox : PC-WIN01 (user_win01) → agents du LXC 200 → DC01. |
| engine.py | Moteur (PDP) : validation, Clingo, décision, chaîne, journal JSONL. |
| generator.py | Générateur de politiques/scénarios + oracle Python indépendant. |
| bench.py | Évaluation section 6 → resultats/*.csv, resultats/resultats.json |
| tests/ | 34 tests (les 8 tests des encadrants, scénarios §4, propriétés, robustesse). |

## Démonstration du lab (WIN01 → DC01)
    # autorisé : lecture de l'annuaire délégué par user_win01 à agent_a
    python engine.py policies/lab.lp lab agent_a get_aduser dc01_annuaire trusted_human_user --contexte heures_ouvrees
    # refusé : ajout au groupe Domain Admins (jamais délégué)
    python engine.py policies/lab.lp lab agent_a add_adgroupmember dc01_groupe_domain_admins trusted_human_user --contexte heures_ouvrees

Arguments : politique org agent action objet source [--contexte C ...] [--now T] [--log fichier].

## Tests et mesures
    python -m pytest -q
    python bench.py resultats      # ~2 min

## Journal (decisions.jsonl)
Champs : timestamp, t_now, org, agent, action, objet, source, contextes, decision, raison, chaine, profondeur,
politique_version, temps_ms. Exemple réel : demo_lab.jsonl.
Raisons de refus (exactement une) : non_autorise, delegant_sans_droit, mandat_revoque, profondeur_depassee,
contexte_faux, source_non_fiable, + entree_invalide, politique_invalide, modele_ambigu, politique_incoherente,
erreur_moteur, log_indisponible.

