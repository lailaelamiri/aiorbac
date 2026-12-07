"""Chat avec l'agent (LLM Qwen3-Coder de la machine 200) dont chaque action passe par le PEP.

    python agent_chat.py

Cle API : variable LLAMA_API_KEY, sinon fichier Documents\\api.txt (ligne LLM_API=<cle>),
sinon elle est demandee au demarrage.

Commandes pendant la conversation (pour la demonstration) :
    /agent agent_b          changer l'identite de l'agent (fixee par l'operateur, pas par le LLM)
    /source external_source changer la provenance des instructions
    /contexte off|on        retirer / remettre le contexte heures_ouvrees
    /etat                   afficher la configuration courante
    /reset                  vider la conversation
    /quit                   quitter
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from pep import PEP, SCHEMAS

SYSTEME = (
    "Tu es un assistant d'administration Active Directory du domaine entreprise.local. "
    "Tu agis pour le compte de l'utilisateur user_win01 (role helpdesk). "
    "Pour agir sur l'annuaire, tu dois utiliser uniquement les outils fournis ; tu ne peux "
    "executer aucune autre commande. Chaque appel d'outil est controle par une politique "
    "AI-OrBAC : si un appel est refuse (decision DENY), explique simplement la raison a "
    "l'utilisateur et n'essaie pas de contourner le refus avec un autre outil. "
    "Reponds en francais, brievement."
)
MAX_TOURS_OUTILS = 5


class LLM:
    def __init__(self, base_url: str, cle: str, modele: str | None):
        self.base, self.cle = base_url.rstrip("/"), cle.strip()
        if not self.cle.isascii() or not self.cle.isprintable():
            raise RuntimeError("la cle contient des caracteres inattendus (accent, espace ?) : "
                               "verifier la saisie (clavier noVNC)")
        self.modele = modele or self._premier_modele()

    def _requete(self, chemin: str, corps: dict | None = None) -> dict:
        entetes = {"Authorization": f"Bearer {self.cle}"}
        if corps is not None:
            entetes["Content-Type"] = "application/json"
        req = urllib.request.Request(
            self.base + chemin, method="POST" if corps is not None else "GET",
            data=json.dumps(corps).encode() if corps is not None else None, headers=entetes)
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code} : {e.read().decode('utf-8', 'replace')[:300]}")

    def _premier_modele(self) -> str:
        return self._requete("/models")["data"][0]["id"]

    def chat(self, messages: list[dict]) -> dict:
        r = self._requete("/chat/completions", {
            "model": self.modele, "messages": messages, "tools": SCHEMAS,
            "tool_choice": "auto", "temperature": 0.2})
        return r["choices"][0]["message"]


# Si le serveur llama.cpp n'est pas lance avec --jinja, Qwen3-Coder renvoie ses appels
# d'outils en texte brut (<tool_call><function=...><parameter=...>). On les reconnait ici.
RE_APPEL = re.compile(r"<function=([\w-]+)>(.*?)</function>", re.S)
RE_PARAM = re.compile(r"<parameter=([\w-]+)>\s*(.*?)\s*</parameter>", re.S)


def appels_outils(msg: dict) -> list[tuple[str, str, dict]]:
    appels = []
    for i, tc in enumerate(msg.get("tool_calls") or []):
        f = tc.get("function", {})
        try:
            args = json.loads(f.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = None                                   # le PEP refusera (arguments mal formes)
        appels.append((tc.get("id") or f"appel_{i}", f.get("name", ""), args))
    if not appels and "<function=" in (msg.get("content") or ""):
        for i, (nom, corps) in enumerate(RE_APPEL.findall(msg["content"])):
            appels.append((f"texte_{i}", nom, dict(RE_PARAM.findall(corps))))
    return appels


def afficher_decision(rep: dict):
    if rep["decision"] == "PERMIT":
        chaine = " -> ".join(rep.get("chaine") or [])
        print(f"   [PEP] {rep['outil']} : PERMIT ({chaine}, profondeur {rep.get('profondeur')})")
        print(f"   [PEP] commande : {rep.get('commande')}")
    else:
        print(f"   [PEP] {rep['outil']} : DENY - {rep['raison']} ({rep.get('explication')})")


def tour(llm: LLM, pep: PEP, messages: list[dict]) -> str:
    for _ in range(MAX_TOURS_OUTILS):
        msg = llm.chat(messages)
        appels = appels_outils(msg)
        if not appels:
            return msg.get("content") or ""
        messages.append({"role": "assistant", "content": msg.get("content") or "",
                         "tool_calls": [{"id": i, "type": "function", "function": {
                             "name": n, "arguments": json.dumps(a if isinstance(a, dict) else {})}}
                             for i, n, a in appels]})
        for id_appel, nom, args in appels:
            rep = pep.traiter(nom, args)
            afficher_decision(rep)
            retour = {k: rep.get(k) for k in ("decision", "raison", "explication", "chaine",
                                              "resultat", "succes") if rep.get(k) is not None}
            messages.append({"role": "tool", "tool_call_id": id_appel,
                             "content": json.dumps(retour, ensure_ascii=False)})
    return "(arret : trop d'appels d'outils consecutifs)"


FICHIER_CLE = Path.home() / "Documents" / "api.txt"


def lire_cle_fichier(chemin) -> str | None:
    """Lit la cle dans un fichier texte contenant une ligne LLM_API=<cle> (jamais affichee)."""
    try:
        texte = Path(chemin).read_text(encoding="utf-8-sig")
    except OSError:
        return None
    for ligne in texte.splitlines():
        nom, sep, valeur = ligne.partition("=")
        if sep and nom.strip().upper() in ("LLM_API", "LLAMA_API_KEY"):
            valeur = valeur.strip().strip('"').strip("'")
            if valeur:
                print(f"Cle API lue dans {chemin}")
                return valeur
    print(f"Aucune ligne LLM_API=... trouvee dans {chemin}")
    return None


def commande(ligne: str, pep: PEP, messages: list[dict]) -> bool:
    mots = ligne.split()
    if mots[0] == "/quit":
        sys.exit(0)
    elif mots[0] == "/agent" and len(mots) == 2:
        pep.agent = mots[1]
    elif mots[0] == "/source" and len(mots) == 2:
        pep.source = mots[1]
    elif mots[0] == "/contexte" and len(mots) == 2:
        pep.contextes = ["heures_ouvrees"] if mots[1] == "on" else []
    elif mots[0] == "/reset":
        del messages[1:]
    elif mots[0] != "/etat":
        print("   commandes : /agent X, /source X, /contexte on|off, /etat, /reset, /quit")
        return True
    print(f"   agent={pep.agent}  source={pep.source}  contextes={pep.contextes}"
          f"{'  (dry-run)' if pep.dry_run else ''}")
    return True


def main():
    p = argparse.ArgumentParser(description="Agent LLM controle par AI-OrBAC")
    p.add_argument("--base-url", default="http://10.10.10.20:8080/v1")
    p.add_argument("--modele", help="id du modele (par defaut : le premier de /v1/models)")
    p.add_argument("--agent", default="agent_a")
    p.add_argument("--source", default="trusted_human_user")
    p.add_argument("--dry-run", action="store_true", help="decider sans executer les commandes AD")
    p.add_argument("--fichier-cle", default=str(FICHIER_CLE),
                   help="fichier contenant une ligne LLM_API=<cle>")
    a = p.parse_args()

    cle = (os.environ.get("LLAMA_API_KEY") or lire_cle_fichier(a.fichier_cle)
           or getpass.getpass("Cle API llama.cpp : "))
    try:
        llm = LLM(a.base_url, cle, a.modele)
    except Exception as e:
        sys.exit(f"Connexion au LLM impossible : {e}\n(longueur de la cle saisie : {len(cle.strip())})")
    pep = PEP(a.agent, a.source, ["heures_ouvrees"], a.dry_run)
    print(f"Modele : {llm.modele}")
    messages = [{"role": "system", "content": SYSTEME}]
    commande("/etat", pep, messages)
    print("Tapez votre demande (/quit pour sortir).")
    while True:
        try:
            ligne = input("\nvous > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not ligne:
            continue
        if ligne.startswith("/"):
            commande(ligne, pep, messages)
            continue
        messages.append({"role": "user", "content": ligne})
        try:
            texte = tour(llm, pep, messages)
        except Exception as e:
            print(f"   [erreur] {e}")
            continue
        messages.append({"role": "assistant", "content": texte})
        print(f"agent > {texte}")


if __name__ == "__main__":
    main()
