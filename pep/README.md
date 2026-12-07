# PEP AI-OrBAC et agent LLM (DC01)

Ajout au livrable 2 : le moteur (dossier parent) n'est pas modifié.

```
vous (console DC01) -> agent_chat.py -> LLM Qwen3-Coder (10.10.10.20:8080)
                                     <- appel d'outil (get_aduser, ...)
                       PEP (pep.py) -> moteur AI-OrBAC -> PERMIT : commande AD executee
                                                       -> DENY   : rien n'est execute, raison renvoyee au LLM
```

- Le LLM ne peut que **demander** un des 3 outils ; il n'exécute rien lui-même.
- Le PEP fixe lui-même l'**agent** (`agent_a` par défaut), la **source** (`trusted_human_user`) et les **contextes** (`heures_ouvrees`) : le LLM ne peut pas les choisir.
- Arguments filtrés par liste blanche avant le moteur (refus `entree_invalide`), donc pas d'injection PowerShell.
- Journaux : `../decisions.jsonl` (moteur) et `pep.jsonl` (PEP, sans mots de passe ni données AD).

| Outil | Action / objet AI-OrBAC | Commande AD |
|---|---|---|
| `get_aduser` | `get_aduser` / `dc01_annuaire` | `Get-ADUser` |
| `set_adaccountpassword` | `set_adaccountpassword` / `dc01_comptes` | `Set-ADAccountPassword -Reset` |
| `add_adgroupmember` | `add_adgroupmember` / `dc01_groupe_domain_admins` (groupes privilégiés) | `Add-ADGroupMember` |

## Utilisation (venv du livrable activé)

```
cd C:\aiorbac\pep
python -m pytest -q test_pep.py                  # 19 tests, sans AD ni LLM
python pep.py get_aduser User1                   # PEP seul : PERMIT + vraie commande AD
python pep.py add_adgroupmember "Domain Admins" User1 --agent agent_b   # DENY delegant_sans_droit
python agent_chat.py                             # chat avec le LLM (cle API demandee)
```

Commandes du chat : `/agent agent_b`, `/source external_source`, `/contexte off|on`, `/etat`, `/reset`, `/quit`.
Option `--dry-run` : le PEP décide mais n'exécute aucune commande AD.

## Limite assumée (lab)

Le PEP tourne avec le compte qui le lance (Administrator de DC01). En production, il utiliserait un compte de service à droits minimaux, et l'agent n'aurait aucun autre accès à DC01.
