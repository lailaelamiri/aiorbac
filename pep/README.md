# Console du lab : Or-BAC, AI-OrBAC, PEP et agent LLM (DC01)

Couche de démonstration au-dessus des deux moteurs, **qui ne sont pas modifiés** :
`..\orbac\` (Or-BAC) et `..\` (AI-OrBAC).

```
navigateur DC01 (http://127.0.0.1:8765)
  └─ console.py ── agent.py ── LLM Qwen3-Coder (10.10.10.20:8080)
                     │            └─ appel d'outil (get_aduser, ...)
                     └─ pep.py ── mode AI-OrBAC : moteur AI-OrBAC (agent par mandat)
                                  mode Or-BAC    : moteur Or-BAC (humain par rôle)
                                  PERMIT → commande AD exécutée · DENY → rien, raison renvoyée
```

## Lancer la console (venv activé)

```
cd C:\aiorbac\pep
python console.py
```
Puis ouvrir **http://127.0.0.1:8765** dans Edge, sur DC01. La clé API est lue dans `Documents\api.txt` (`LLM_API=...`).

| Onglet | Contenu |
|---|---|
| Agent | Chat avec le LLM ; chaque appel d'outil affiche le verdict, la chaîne de délégation dessinée (cercle = humain, hexagone = agent), la raison, la commande AD, l'avis de l'autre moteur et le chronométrage. Réglages : mode, agent, source, contexte, exécution réelle ou à blanc. |
| Politique | Texte de la politique active, graphe des mandats (profondeur, N_max, révocations), historique. Sur DC01 : modifier, **Vérifier** (syntaxe, prédicats, effet sur toutes les décisions), **Enregistrer**, rétablir une version ou la politique livrée. Sur PC-WIN01 : lecture seule. |
| Décisions | Interroger chaque moteur seul (sans LLM ni AD) ; scénarios de référence (ceux de `console.py`) joués sur les deux moteurs. |
| Tests | Lance les tests d'Or-BAC (26), d'AI-OrBAC (34) et de la console (51) avec pytest. Graphes : tests par fichier, tests les plus longs. Pour chaque test : description du fichier, docstring et commentaires, paramètres, durée, code exact et message d'échec. |
| Chronométrage | Banc de latence de chaque moteur sur la politique active (moyenne, médiane, p95, p99, histogramme, conformité) et historique des temps de bout en bout (LLM, moteur, AD, tokens/s). |
| Journal | Dernières lignes de `pep.jsonl`, `decisions.jsonl` (AI-OrBAC) et `decisions_lab.jsonl` (Or-BAC). |

**Mode clair ou sombre** : commutateur en haut à droite. Le choix est gardé dans le navigateur ; au premier lancement, la console suit le réglage de Windows.

Trois couleurs, chacune avec un sens : or (Or-BAC, humains, autorisé), prune (AI-OrBAC, agents), vermillon (refusé uniquement). Aucun bleu. Police Instrument Sans intégrée (licence SIL OFL 1.1). La demande est représentée par une ligne, entourée d'un faisceau de brins fins : elle vibre pendant que le modèle répond, passe le PEP si la décision est PERMIT, s'y arrête si elle est DENY, et s'arrête juste avant l'annuaire si Windows refuse. Onglet Tests : un trait par test, sa hauteur suit sa durée (échelle logarithmique). Les brins se figent d'eux-mêmes si la machine est trop lente, et toutes les animations se coupent si Windows a « Effets d'animation » désactivé.

## Politique centrale (SYSVOL)

- Politique active : `\\entreprise.local\SYSVOL\entreprise.local\aiorbac\lab_actif.lp` (variable `AIORBAC_STORE` pour un autre dossier).
- Au premier lancement sur DC01 (Administrator), la console crée ce dossier en **copiant** `policies\lab.lp`. Le fichier livré n'est jamais modifié.
- Chaque enregistrement est validé d'abord ; l'ancienne version va dans `historique\`, et `modifications.jsonl` trace qui, quand, quoi.
- Les consoles relisent la politique avant chaque décision : une modification faite sur DC01 s'applique tout de suite sur PC-WIN01.
- Les droits d'écriture sont ceux de Windows sur SYSVOL : User1 lit, seuls les administrateurs du domaine écrivent. Si SYSVOL est injoignable, la console utilise `lab.lp` livré en lecture seule et l'indique.

## Identité : la session Windows

- Le PEP lit le compte de la session avec `whoami` (jeton du processus) et le traduit en sujet de la politique via `identites.json` :
  `ENTREPRISE\user1` → `user_win01` (helpdesk) ; `ENTREPRISE\administrator` → `admin_dc01` (domain_admin). Un compte absent n'a aucun rôle.
- L'interface ne permet pas de changer d'humain : sur **PC-WIN01** la console agit pour User1, sur **DC01** pour Administrator.
- Mode AI-OrBAC : la chaîne de délégation renvoyée par le moteur doit **partir de l'utilisateur de la session** ; sinon DENY `agent_d_un_autre_utilisateur` (ex. Administrator ne peut pas utiliser `agent_a`, mandaté par `user_win01`).
- Les commandes AD s'exécutent avec les droits Windows de la session : si la politique dit PERMIT mais que l'AD refuse (ex. User1 qui réinitialise un mot de passe), la console affiche **PERMIT · REFUSÉ PAR L'AD** (seconde couche).
- Sur PC-WIN01, le PEP protège contre l'**agent** : il ne peut jamais dépasser ce que la politique accorde à User1. User1 lui-même reste limité par ses droits AD.

## Les deux moteurs sur la même politique

- **AI-OrBAC** juge la politique active (SYSVOL, sinon `policies\lab.lp`) telle quelle (rôles, mandats, provenance, profondeur, révocation).
- **Or-BAC** juge `_genere\orbac_lab.lp`, régénéré à chaque changement de la politique active en ne gardant que `employ`, `use`, `consider`, `permission` (article, section 2). Les deux moteurs voient donc la même organisation.
- Chaque décision du PEP montre aussi, à titre indicatif, ce que l'autre moteur aurait répondu pour le **même** demandeur (ex. Or-BAC face à `agent_a` → `sujet_sans_role` : Or-BAC ne connaît pas les agents).

## Opérations AD sans module à installer

Les trois outils passent par **ADSI/LDAP** (`System.DirectoryServices`, intégré à Windows) : pas besoin du module ActiveDirectory (RSAT). Le script PowerShell est transmis en `-EncodedCommand` et s'exécute avec les droits de la session Windows.

## Sécurité du PEP

- Le LLM ne peut que **demander** un des 3 outils ; l'identité, la source et le contexte sont fixés par le PEP.
- Arguments filtrés par liste blanche avant les moteurs (refus `entree_invalide`) : pas d'injection PowerShell.
- La console n'écoute que sur 127.0.0.1, refuse un en-tête `Host` non local et exige `X-Console` sur chaque POST.
- Journaux sans mot de passe ni donnée AD.
- Limite assumée (lab) : le PEP tourne avec le compte qui le lance (Administrator). En production : compte de service à droits minimaux.

## En ligne de commande

```
python -m pytest -q test_pep.py
python pep.py get_aduser User1
python pep.py add_adgroupmember "Domain Admins" User1 --agent agent_b
python pep.py add_adgroupmember "Domain Admins" User1 --mode orbac --sujet user_win01
python agent_chat.py            # chat en terminal (/mode, /agent, /sujet, /source, /contexte)
```
