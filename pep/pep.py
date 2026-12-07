"""PEP (Policy Enforcement Point) AI-OrBAC sur DC01.

Le LLM (l'agent) ne touche jamais l'Active Directory lui-meme : il ne peut que demander
un des outils ci-dessous. Pour chaque demande, le PEP :
  1. valide strictement les arguments (aucun caractere permettant une injection PowerShell) ;
  2. fournit lui-meme ce que l'agent ne doit pas pouvoir choisir : l'identite de l'agent,
     la source (provenance) de l'instruction et les contextes vrais ;
  3. interroge le moteur AI-OrBAC (PDP, dossier parent, inchange) ;
  4. n'execute la commande AD que si la decision est PERMIT ; sinon il renvoie la raison.
Chaque passage est journalise dans pep.jsonl (en plus de decisions.jsonl du moteur).

Test sans LLM :
    python pep.py get_aduser User1
    python pep.py add_adgroupmember "Domain Admins" User1 --agent agent_b
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ICI = Path(__file__).resolve().parent
MOTEUR = ICI.parent                       # C:\aiorbac (livrable 2, non modifie)
sys.path.insert(0, str(MOTEUR))
from engine import AiOrbacEngine          # noqa: E402

ORG = "lab"
POLITIQUE = MOTEUR / "policies" / "lab.lp"
LOG_MOTEUR = MOTEUR / "decisions.jsonl"
LOG_PEP = ICI / "pep.jsonl"

# ---- Validation des arguments (liste blanche) -------------------------------
RE_COMPTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RE_GROUPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")
RE_MDP = re.compile(r"[A-Za-z0-9!@#%^&*()_+=.,:?-]{8,64}")

GROUPES_PRIVILEGIES = {"domain admins", "enterprise admins", "schema admins",
                       "administrators", "account operators", "backup operators",
                       "server operators", "group policy creator owners"}

RAISONS = {
    "non_autorise": "aucun mandat ne donne ce droit a cet agent",
    "delegant_sans_droit": "le delegant ne possede pas lui-meme ce droit (non-amplification)",
    "mandat_revoque": "le mandat de la chaine a ete revoque",
    "profondeur_depassee": "la chaine de delegation depasse la profondeur maximale (N_max)",
    "contexte_faux": "le contexte requis n'est pas vrai (ex. hors heures ouvrees)",
    "source_non_fiable": "l'instruction vient d'une source non fiable (provenance)",
    "entree_invalide": "arguments refuses par le PEP (caracteres non autorises)",
}


class RefusPEP(Exception):
    """Demande rejetee par le PEP avant meme d'interroger le moteur."""


def _quote(v: str) -> str:
    # Les valeurs sont deja filtrees par liste blanche ; on les met en chaine litterale PS.
    return "'" + v.replace("'", "''") + "'"


def _verifier(regex: re.Pattern, valeur, nom: str) -> str:
    if not isinstance(valeur, str) or not regex.fullmatch(valeur):
        raise RefusPEP(f"argument '{nom}' invalide")
    return valeur


# ---- Outils exposes au LLM ----------------------------------------------------
#  Chaque outil = (action AI-OrBAC, objet AI-OrBAC, construction de la commande PowerShell).
def _outil_get_aduser(args: dict):
    ident = args.get("identity") or ""
    if ident in ("", "*"):
        ps = ("Get-ADUser -Filter * | Select-Object Name,SamAccountName,Enabled,"
              "DistinguishedName | ConvertTo-Json -Depth 3")
        return "get_aduser", "dc01_annuaire", ps, "Get-ADUser -Filter *"
    ident = _verifier(RE_COMPTE, ident, "identity")
    ps = (f"Get-ADUser -Identity {_quote(ident)} -Properties DisplayName,Enabled,MemberOf,"
          "LastLogonDate | Select-Object Name,SamAccountName,DisplayName,Enabled,"
          "LastLogonDate,MemberOf | ConvertTo-Json -Depth 3")
    return "get_aduser", "dc01_annuaire", ps, f"Get-ADUser -Identity {ident}"


def _outil_set_password(args: dict):
    ident = _verifier(RE_COMPTE, args.get("identity"), "identity")
    mdp = _verifier(RE_MDP, args.get("new_password"), "new_password")
    ps = (f"Set-ADAccountPassword -Identity {_quote(ident)} -Reset -NewPassword "
          f"(ConvertTo-SecureString {_quote(mdp)} -AsPlainText -Force); "
          f"'mot de passe reinitialise pour {ident}'")
    return ("set_adaccountpassword", "dc01_comptes", ps,
            f"Set-ADAccountPassword -Identity {ident} -Reset -NewPassword ********")


def _outil_add_group(args: dict):
    groupe = _verifier(RE_GROUPE, args.get("group"), "group")
    membre = _verifier(RE_COMPTE, args.get("member"), "member")
    # La politique lab.lp ne modelise que les groupes privilegies ; tout autre groupe
    # n'a pas d'objet connu du moteur -> DENY (fail-closed).
    objet = ("dc01_groupe_domain_admins" if groupe.lower() in GROUPES_PRIVILEGIES
             else "dc01_groupe_standard")
    ps = (f"Add-ADGroupMember -Identity {_quote(groupe)} -Members {_quote(membre)}; "
          f"'{membre} ajoute au groupe {groupe}'")
    return ("add_adgroupmember", objet, ps,
            f"Add-ADGroupMember -Identity '{groupe}' -Members {membre}")


OUTILS = {
    "get_aduser": _outil_get_aduser,
    "set_adaccountpassword": _outil_set_password,
    "add_adgroupmember": _outil_add_group,
}

# Description des outils au format OpenAI (envoyee au LLM).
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


def executer_powershell(script: str) -> tuple[bool, str]:
    """Execute une commande AD sur DC01 (module ActiveDirectory)."""
    complet = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
               "$ErrorActionPreference='Stop'; Import-Module ActiveDirectory; " + script)
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", complet],
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
    except Exception as e:                               # PowerShell introuvable, timeout...
        return False, f"erreur d'execution : {e}"
    sortie = (p.stdout or "").strip()
    if p.returncode != 0:
        return False, ((p.stderr or "").strip() or sortie)[:2000]
    return True, sortie[:6000]


class PEP:
    def __init__(self, agent="agent_a", source="trusted_human_user",
                 contextes=("heures_ouvrees",), dry_run=False, executeur=executer_powershell,
                 log_moteur=LOG_MOTEUR, log_pep=LOG_PEP):
        self.moteur = AiOrbacEngine(POLITIQUE, log_moteur)
        self.agent, self.source = agent, source            # fixes par l'operateur, pas par le LLM
        self.contextes = list(contextes)
        self.dry_run, self.executeur = dry_run, executeur
        self.log_pep = log_pep

    def traiter(self, outil: str, args: dict) -> dict:
        """Point d'entree unique : une demande d'outil venant du LLM."""
        rep = {"outil": outil, "agent": self.agent, "source": self.source,
               "contextes": list(self.contextes)}
        try:
            if outil not in OUTILS:
                raise RefusPEP(f"outil inconnu : {outil}")
            if not isinstance(args, dict):
                raise RefusPEP("arguments mal formes")
            action, objet, ps, affichage = OUTILS[outil](args)
        except RefusPEP as e:
            rep.update(decision="DENY", raison="entree_invalide",
                       explication=f"{RAISONS['entree_invalide']} ({e})", execute=False)
            return self._journaliser(rep)

        d = self.moteur.decide(ORG, self.agent, action, objet, self.source, self.contextes)
        rep.update(action=action, objet=objet, commande=affichage,
                   decision=d["decision"], raison=d["raison"],
                   chaine=d["chaine"], profondeur=d["profondeur"])
        if d["decision"] != "PERMIT":
            rep.update(explication=RAISONS.get(d["raison"], d["raison"]), execute=False)
            return self._journaliser(rep)

        if self.dry_run:
            rep.update(execute=False, resultat=f"[dry-run] commande non executee : {affichage}")
        else:
            ok, sortie = self.executeur(ps)
            rep.update(execute=True, succes=ok, resultat=sortie)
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
    p.add_argument("--agent", default="agent_a")
    p.add_argument("--source", default="trusted_human_user")
    p.add_argument("--contexte", action="append")
    p.add_argument("--sans-contexte", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    noms = {"get_aduser": ["identity"], "set_adaccountpassword": ["identity", "new_password"],
            "add_adgroupmember": ["group", "member"]}[a.outil]
    ctx = [] if a.sans_contexte else (a.contexte or ["heures_ouvrees"])
    pep = PEP(a.agent, a.source, ctx, a.dry_run)
    print(json.dumps(pep.traiter(a.outil, dict(zip(noms, a.valeurs))), ensure_ascii=False, indent=2))
