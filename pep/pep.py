"""PEP (Policy Enforcement Point) sur DC01, pour les deux moteurs (Or-BAC et AI-OrBAC).

Le LLM (ou un humain) ne touche jamais l'Active Directory lui-meme : il ne peut que
demander un des outils ci-dessous. Pour chaque demande, le PEP :
  1. valide strictement les arguments (liste blanche, pas d'injection PowerShell) ;
  2. fournit lui-meme ce que le demandeur ne doit pas choisir : l'identite de l'humain,
     LUE DANS LA SESSION WINDOWS (whoami -> identites.json), la source (provenance) de
     l'instruction et les contextes vrais ;
  3. interroge le moteur du mode choisi :
       - mode "aiorbac" : moteur AI-OrBAC, un AGENT agit par mandat (delegation, provenance...) ;
       - mode "orbac"   : moteur Or-BAC, un HUMAIN agit directement selon son role ;
  4. en mode AI-OrBAC, verifie que la chaine de delegation part bien de l'humain de la
     session (un utilisateur ne peut pas se servir de l'agent mandate par un autre) ;
  5. n'execute la commande AD que si la decision est PERMIT, avec les droits Windows de la
     session : l'AD applique ensuite ses propres permissions (seconde couche).
Chaque passage est chronometre (validation, moteur, commande AD) et journalise dans
pep.jsonl, en plus du journal de chaque moteur.

Test sans LLM :
    python pep.py get_aduser User1
    python pep.py add_adgroupmember "Domain Admins" User1 --agent agent_b
    python pep.py add_adgroupmember "Domain Admins" User1 --mode orbac
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import engines
from engines import ORG
from politique import MagasinPolitique, sha

ICI = Path(__file__).resolve().parent
LOG_MOTEUR_L2 = engines.DIR_L2 / "decisions.jsonl"
LOG_MOTEUR_L1 = engines.DIR_L1 / "decisions_lab.jsonl"
LOG_PEP = ICI / "pep.jsonl"
FICHIER_IDENTITES = ICI / "identites.json"
MODES = ("aiorbac", "orbac")
SUJET_INCONNU = "compte_non_reconnu"


def session_windows() -> str:
    """Compte de la session, lu dans le jeton du processus (whoami), pas dans une variable
    d'environnement que l'utilisateur pourrait modifier."""
    try:
        r = subprocess.run(["whoami"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip().lower()
    except Exception:
        pass
    dom = os.environ.get("USERDOMAIN", "")
    return (f"{dom}\\{getpass.getuser()}" if dom else getpass.getuser()).lower()


def charger_identites(chemin=FICHIER_IDENTITES) -> dict:
    try:
        d = json.loads(Path(chemin).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return {k.lower(): v for k, v in d.items() if not k.startswith("_") and isinstance(v, str)}

# ---- Validation des arguments (liste blanche) -------------------------------
RE_COMPTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RE_GROUPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")
RE_MDP = re.compile(r"[A-Za-z0-9!@#%^&*()_+=.,:?-]{8,64}")

GROUPES_PRIVILEGIES = {"domain admins", "enterprise admins", "schema admins",
                       "administrators", "account operators", "backup operators",
                       "server operators", "group policy creator owners"}

RAISONS = {
    # AI-OrBAC
    "non_autorise": "aucun mandat ne donne ce droit a cet agent",
    "delegant_sans_droit": "le delegant ne possede pas lui-meme ce droit (non-amplification)",
    "mandat_revoque": "un mandat de la chaine a ete revoque",
    "profondeur_depassee": "la chaine de delegation depasse la profondeur maximale (N_max)",
    "source_non_fiable": "l'instruction vient d'une source non fiable (provenance)",
    # Or-BAC
    "sujet_sans_role": "le sujet n'a aucun role dans l'organisation",
    "pas_de_permission": "aucune permission du role ne couvre cette action sur cet objet",
    # communs
    "contexte_faux": "le contexte requis n'est pas vrai (ex. hors heures ouvrees)",
    "entree_invalide": "arguments refuses par le PEP (caracteres non autorises)",
    # PEP
    "agent_d_un_autre_utilisateur": "la chaine de delegation de cet agent ne part pas de "
                                    "l'utilisateur de la session",
}


class RefusPEP(Exception):
    """Demande rejetee par le PEP avant meme d'interroger le moteur."""


def _quote(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def _verifier(regex: re.Pattern, valeur, nom: str) -> str:
    if not isinstance(valeur, str) or not regex.fullmatch(valeur):
        raise RefusPEP(f"argument '{nom}' invalide")
    return valeur


# ---- Outils exposes au LLM ----------------------------------------------------
#  Chaque outil = (action, objet pour les moteurs, script PowerShell, texte affiche).
#  Les scripts passent par ADSI/LDAP (System.DirectoryServices, integre a Windows) : aucun
#  module a installer, et chaque operation s'execute avec les droits de la session Windows,
#  l'Active Directory appliquant ses propres permissions.
def _outil_get_aduser(args: dict):
    ident = args.get("identity") or ""
    if ident in ("", "*"):
        ps = ("$s = New-Object DirectoryServices.DirectorySearcher; "
              "$s.Filter = '(&(objectCategory=person)(objectClass=user))'; $s.PageSize = 500; "
              "@($s.FindAll() | ForEach-Object { Decrire $_ }) | "
              "Select-Object Name,SamAccountName,Enabled | ConvertTo-Json -Depth 3")
        return "get_aduser", "dc01_annuaire", ps, "Get-ADUser -Filter *   [LDAP/ADSI]"
    ident = _verifier(RE_COMPTE, ident, "identity")
    ps = f"Decrire (TrouverCompte {_quote(ident)}) | ConvertTo-Json -Depth 3"
    return "get_aduser", "dc01_annuaire", ps, f"Get-ADUser {ident}   [LDAP/ADSI]"


def _outil_set_password(args: dict):
    ident = _verifier(RE_COMPTE, args.get("identity"), "identity")
    mdp = _verifier(RE_MDP, args.get("new_password"), "new_password")
    ps = (f"$e = (TrouverCompte {_quote(ident)}).GetDirectoryEntry(); "
          f"[void]$e.Invoke('SetPassword', {_quote(mdp)}); "
          f"'mot de passe reinitialise pour {ident}'")
    return ("set_adaccountpassword", "dc01_comptes", ps,
            f"Set-ADAccountPassword {ident} -Reset -NewPassword ********   [LDAP/ADSI]")


def _outil_add_group(args: dict):
    groupe = _verifier(RE_GROUPE, args.get("group"), "group")
    membre = _verifier(RE_COMPTE, args.get("member"), "member")
    # lab.lp ne modelise que les groupes privilegies ; tout autre groupe n'a pas d'objet
    # connu des moteurs -> DENY (fail-closed).
    objet = ("dc01_groupe_domain_admins" if groupe.lower() in GROUPES_PRIVILEGIES
             else "dc01_groupe_standard")
    ps = (f"$g = (TrouverGroupe {_quote(groupe)}).GetDirectoryEntry(); "
          f"$u = TrouverCompte {_quote(membre)}; "
          "[void]$g.Invoke('Add', 'LDAP://' + [string]$u.Properties['distinguishedname'][0]); "
          f"'{membre} ajoute au groupe {groupe}'")
    return ("add_adgroupmember", objet, ps,
            f"Add-ADGroupMember '{groupe}' -Members {membre}   [LDAP/ADSI]")


OUTILS = {
    "get_aduser": _outil_get_aduser,
    "set_adaccountpassword": _outil_set_password,
    "add_adgroupmember": _outil_add_group,
}

SCHEMAS = [
    {"type": "function", "function": {
        "name": "get_aduser",
        "description": "Lire l'annuaire Active Directory du domaine entreprise.local. Sans "
                       "identity (ou '*'), liste tous les utilisateurs.",
        "parameters": {"type": "object", "properties": {
            "identity": {"type": "string",
                         "description": "SamAccountName de l'utilisateur, ex. User1"}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "set_adaccountpassword",
        "description": "Reinitialiser le mot de passe d'un compte utilisateur du domaine.",
        "parameters": {"type": "object", "properties": {
            "identity": {"type": "string", "description": "SamAccountName"},
            "new_password": {"type": "string",
                             "description": "Nouveau mot de passe (8 caracteres minimum)"}},
            "required": ["identity", "new_password"]}}},
    {"type": "function", "function": {
        "name": "add_adgroupmember",
        "description": "Ajouter un utilisateur a un groupe Active Directory.",
        "parameters": {"type": "object", "properties": {
            "group": {"type": "string", "description": "Nom du groupe, ex. Domain Admins"},
            "member": {"type": "string", "description": "SamAccountName a ajouter"}},
            "required": ["group", "member"]}}},
]


# Fonctions communes aux scripts (ADSI, sans module ActiveDirectory).
PRELUDE_PS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
function Premier($v) { if ($v -and $v.Count -gt 0) { [string]$v[0] } else { '' } }
function TrouverCompte([string]$sam) {
  $s = New-Object DirectoryServices.DirectorySearcher
  $s.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$sam))"
  $r = $s.FindOne()
  if (-not $r) { throw "compte introuvable dans l'annuaire : $sam" }
  $r
}
function TrouverGroupe([string]$nom) {
  $s = New-Object DirectoryServices.DirectorySearcher
  $s.Filter = "(&(objectClass=group)(sAMAccountName=$nom))"
  $r = $s.FindOne()
  if (-not $r) { throw "groupe introuvable dans l'annuaire : $nom" }
  $r
}
function Decrire($r) {
  $p = $r.Properties
  $uac = Premier $p['useraccountcontrol']
  [pscustomobject]@{
    Name = Premier $p['name']
    SamAccountName = Premier $p['samaccountname']
    DisplayName = Premier $p['displayname']
    Enabled = if ($uac) { -not ([int]$uac -band 2) } else { $null }
    MemberOf = @($p['memberof'] | ForEach-Object { (([string]$_) -split ',')[0] -replace '^CN=', '' })
    DistinguishedName = Premier $p['distinguishedname']
  }
}
"""


def executer_powershell(script: str) -> tuple[bool, str]:
    """Execute une operation AD avec les droits de la session Windows (ADSI/LDAP)."""
    complet = (PRELUDE_PS + "\ntry {\n" + script + "\n} catch {\n"
               "  $m = $_.Exception; while ($m.InnerException) { $m = $m.InnerException }\n"
               "  [Console]::Error.WriteLine($m.Message); exit 1\n}\n")
    # -EncodedCommand (UTF-16LE en base64) : le script multi-lignes est transmis tel quel,
    # sans probleme de guillemets ni de lecture ligne par ligne.
    encode = base64.b64encode(complet.encode("utf-16-le")).decode("ascii")
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encode],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=60)
    except Exception as e:
        return False, f"erreur d'execution : {e}"
    sortie = (p.stdout or "").strip()
    if p.returncode != 0:
        return False, ((p.stderr or "").strip() or sortie)[:2000]
    return True, sortie[:6000]


def _ms(debut: float) -> float:
    return round((time.perf_counter() - debut) * 1000, 3)


class PEP:
    def __init__(self, agent="agent_a", source="trusted_human_user",
                 contextes=("heures_ouvrees",), dry_run=False, executeur=executer_powershell,
                 log_moteur=LOG_MOTEUR_L2, log_pep=LOG_PEP, mode="aiorbac", session=None,
                 log_moteur_l1=LOG_MOTEUR_L1, identites=None, magasin=None):
        # Politique : copie de travail centrale (SYSVOL) si disponible, sinon lab.lp livre.
        self.magasin = magasin or MagasinPolitique()
        self._logs = (log_moteur, log_moteur_l1)
        self.politique_sha = None
        self.rafraichir_politique()
        # Identite de l'humain : la session Windows, jamais un choix du LLM ou de l'interface.
        self.session = (session or session_windows()).lower()
        self.machine = socket.gethostname()
        self.identites = charger_identites() if identites is None else identites
        self.sujet = self.identites.get(self.session, SUJET_INCONNU)
        # Fixes par l'operateur, jamais par le LLM :
        self.mode, self.agent = mode, agent
        self.source, self.contextes = source, list(contextes)
        self.dry_run, self.executeur = dry_run, executeur
        self.log_pep = log_pep

    def rafraichir_politique(self) -> bool:
        """Recharge les deux moteurs si la politique active a change (ex. modifiee sur DC01)."""
        chemin = self.magasin.chemin_actif()
        texte = chemin.read_text(encoding="utf-8")
        if sha(texte) == self.politique_sha:
            return False
        log2, log1 = self._logs
        self.politique_chemin, self.politique_sha = chemin, sha(texte)
        self.l2 = engines.AiOrbacEngine(chemin, log2)
        self._l2_cmp = engines.AiOrbacEngine(chemin, None)
        if engines.OrbacEngine:
            derivee = engines.politique_orbac_du_lab(chemin)
            self.l1 = engines.OrbacEngine(derivee, log1)
            # Copie sans journal, pour la colonne "comparaison" (l'autre moteur, a titre indicatif)
            self._l1_cmp = engines.OrbacEngine(derivee, None)
        else:
            self.l1 = self._l1_cmp = None
        return True

    @property
    def demandeur(self) -> str:
        return self.agent if self.mode == "aiorbac" else self.sujet

    def _juger(self, mode: str, action: str, objet: str, comparaison=False) -> dict:
        """Une decision d'un moteur, chronometree. Retourne decision, raison, chaine, ms.
        En comparaison, l'autre moteur juge le MEME demandeur (ex. Or-BAC face a agent_a)."""
        t = time.perf_counter()
        qui = self.demandeur if comparaison else (self.agent if mode == "aiorbac" else self.sujet)
        l2 = self._l2_cmp if comparaison else self.l2
        l1 = self._l1_cmp if comparaison else self.l1
        if mode == "aiorbac":
            d = l2.decide(ORG, qui, action, objet, self.source, self.contextes)
            return {"moteur": "AI-OrBAC", "demandeur": qui,
                    "decision": d["decision"], "raison": d["raison"], "chaine": d["chaine"],
                    "profondeur": d["profondeur"], "ms": _ms(t)}
        if l1 is None:
            return {"moteur": "Or-BAC", "demandeur": qui, "decision": "DENY",
                    "raison": "moteur_indisponible", "chaine": [], "profondeur": None, "ms": _ms(t),
                    "detail": engines.ERREUR_L1}
        d = l1.decide(ORG, qui, action, objet, self.contextes)
        return {"moteur": "Or-BAC", "demandeur": qui,
                "decision": d["decision"], "raison": d["raison"],
                "chaine": [qui] if d["decision"] == "PERMIT" else [],
                "profondeur": 0 if d["decision"] == "PERMIT" else None, "ms": _ms(t)}

    def traiter(self, outil: str, args: dict) -> dict:
        """Point d'entree unique : une demande d'outil venant du LLM ou d'un humain."""
        t0 = time.perf_counter()
        self.rafraichir_politique()
        rep = {"outil": outil, "mode": self.mode, "demandeur": self.demandeur,
               "agent": self.agent, "sujet": self.sujet, "session": self.session,
               "machine": self.machine, "politique": self.politique_sha, "source": self.source,
               "contextes": list(self.contextes), "dry_run": self.dry_run}
        temps = {"validation_ms": 0.0, "moteur_ms": 0.0, "ad_ms": 0.0, "pep_ms": 0.0}
        rep["temps"] = temps
        try:
            if outil not in OUTILS:
                raise RefusPEP(f"outil inconnu : {outil}")
            if not isinstance(args, dict):
                raise RefusPEP("arguments mal formes")
            action, objet, ps, affichage = OUTILS[outil](args)
        except RefusPEP as e:
            temps["validation_ms"] = temps["pep_ms"] = _ms(t0)
            rep.update(decision="DENY", raison="entree_invalide",
                       explication=f"{RAISONS['entree_invalide']} ({e})", execute=False)
            return self._journaliser(rep)
        temps["validation_ms"] = _ms(t0)

        principal = self._juger(self.mode, action, objet)
        autre_mode = "orbac" if self.mode == "aiorbac" else "aiorbac"
        autre = (self._juger(autre_mode, action, objet, comparaison=True)
                 if (autre_mode == "aiorbac" or self.l1) else None)
        temps["moteur_ms"] = principal["ms"]
        rep.update(action=action, objet=objet, commande=affichage, moteur=principal["moteur"],
                   decision=principal["decision"], raison=principal["raison"],
                   chaine=principal["chaine"], profondeur=principal["profondeur"],
                   comparaison=autre and {k: autre[k] for k in
                                          ("moteur", "demandeur", "decision", "raison", "chaine")})
        # Liaison a la session : l'agent doit avoir ete mandate (directement ou par chaine)
        # par l'humain connecte. Le moteur dit si la chaine est valide ; le PEP dit si elle
        # appartient bien a cet utilisateur.
        if (self.mode == "aiorbac" and principal["decision"] == "PERMIT"
                and (not principal["chaine"] or principal["chaine"][0] != self.sujet)):
            racine = principal["chaine"][0] if principal["chaine"] else "?"
            rep.update(decision="DENY", raison="agent_d_un_autre_utilisateur",
                       decision_moteur="PERMIT", chaine_moteur=principal["chaine"], chaine=[],
                       profondeur=None)
            rep["explication"] = (f"{RAISONS['agent_d_un_autre_utilisateur']} : {self.agent} agit "
                                  f"pour {racine}, la session est {self.session} ({self.sujet})")
            rep["execute"] = False
        elif principal["decision"] != "PERMIT":
            rep.update(explication=RAISONS.get(principal["raison"], principal["raison"]),
                       execute=False)
        elif self.dry_run:
            rep.update(execute=False, resultat=f"[dry-run] commande non executee : {affichage}")
        else:
            t = time.perf_counter()
            ok, sortie = self.executeur(ps)
            temps["ad_ms"] = _ms(t)
            rep.update(execute=True, succes=ok, resultat=sortie)
            if not ok:
                # PERMIT de la politique, mais Windows/AD refuse avec les droits de la session.
                rep["bloque_par"] = "ad"
                rep["explication"] = ("autorise par la politique, mais refuse par l'Active Directory "
                                      f"avec les droits de {self.session}")
        temps["pep_ms"] = _ms(t0)
        return self._journaliser(rep)

    def _journaliser(self, rep: dict) -> dict:
        ligne = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), **rep}
        ligne.pop("resultat", None)                      # pas de donnees AD dans le journal
        try:
            with open(self.log_pep, "a", encoding="utf-8") as f:
                f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return rep


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Tester le PEP sans LLM")
    p.add_argument("outil", choices=sorted(OUTILS))
    p.add_argument("valeurs", nargs="*", help="get_aduser [identity] | "
                   "set_adaccountpassword identity mdp | add_adgroupmember groupe membre")
    p.add_argument("--mode", choices=MODES, default="aiorbac")
    p.add_argument("--agent", default="agent_a", help="mode aiorbac")
    p.add_argument("--source", default="trusted_human_user")
    p.add_argument("--contexte", action="append")
    p.add_argument("--sans-contexte", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    noms = {"get_aduser": ["identity"], "set_adaccountpassword": ["identity", "new_password"],
            "add_adgroupmember": ["group", "member"]}[a.outil]
    ctx = [] if a.sans_contexte else (a.contexte or ["heures_ouvrees"])
    pep = PEP(a.agent, a.source, ctx, a.dry_run, mode=a.mode)
    print(f"session {pep.session} sur {pep.machine} -> sujet {pep.sujet}")
    print(json.dumps(pep.traiter(a.outil, dict(zip(noms, a.valeurs))), ensure_ascii=False, indent=2))
