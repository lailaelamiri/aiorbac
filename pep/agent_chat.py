"""Chat en terminal avec l'agent (LLM Qwen3-Coder) controle par le PEP.
(La console web, plus complete, est console.py.)

    python agent_chat.py

Cle API : variable LLAMA_API_KEY, sinon fichier Documents\\api.txt (ligne LLM_API=<cle>),
sinon elle est demandee au demarrage.

Commandes pendant la conversation :
    /mode aiorbac|orbac     moteur utilise (aiorbac : agent par mandat ; orbac : humain par role)
    /agent agent_b          identite de l'agent (mode aiorbac)
    /source external_source provenance des instructions
    /contexte off|on        retirer / remettre le contexte heures_ouvrees
    /etat  /reset  /quit
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from agent import FICHIER_CLE, LLM, Agent, lire_cle_fichier, resume_chrono
from pep import MODES, PEP


def afficher_decision(rep: dict):
    t = rep["temps"]
    if rep.get("bloque_par") == "ad":
        print(f"   [PEP/{rep['mode']}] {rep['outil']} : PERMIT par la politique, REFUSE PAR L'AD "
              f"- {str(rep.get('resultat', ''))[:200]}")
    elif rep["decision"] == "PERMIT":
        chaine = " -> ".join(rep.get("chaine") or [])
        print(f"   [PEP/{rep['mode']}] {rep['outil']} : PERMIT ({chaine}, profondeur "
              f"{rep.get('profondeur')}) - moteur {t['moteur_ms']:.1f} ms")
        print(f"   [PEP] commande : {rep.get('commande')}"
              + (f" - AD {t['ad_ms']:.0f} ms" if rep.get("execute") else " (non executee)"))
    else:
        print(f"   [PEP/{rep['mode']}] {rep['outil']} : DENY - {rep['raison']} "
              f"({rep.get('explication')}) - moteur {t['moteur_ms']:.1f} ms")
    c = rep.get("comparaison")
    if c:
        print(f"   [comparaison] {c['moteur']} ({c['demandeur']}) : {c['decision']}"
              + (f" - {c['raison']}" if c.get("raison") else ""))


def etat(pep: PEP):
    qui = f"agent={pep.agent}" if pep.mode == "aiorbac" else ""
    print(f"   session={pep.session} -> {pep.sujet}  mode={pep.mode}  {qui}  source={pep.source}  contextes={pep.contextes}"
          f"{'  (dry-run)' if pep.dry_run else ''}")


def commande(ligne: str, agent: Agent):
    pep, mots = agent.pep, ligne.split()
    if mots[0] == "/quit":
        sys.exit(0)
    elif mots[0] == "/mode" and len(mots) == 2 and mots[1] in MODES:
        pep.mode = mots[1]
    elif mots[0] == "/agent" and len(mots) == 2:
        pep.agent = mots[1]
    elif mots[0] == "/source" and len(mots) == 2:
        pep.source = mots[1]
    elif mots[0] == "/contexte" and len(mots) == 2:
        pep.contextes = ["heures_ouvrees"] if mots[1] == "on" else []
    elif mots[0] == "/reset":
        agent.reset()
    elif mots[0] != "/etat":
        print("   commandes : /mode aiorbac|orbac, /agent X, /source X, "
              "/contexte on|off, /etat, /reset, /quit")
        return
    etat(pep)


def main():
    p = argparse.ArgumentParser(description="Agent LLM controle par Or-BAC / AI-OrBAC")
    p.add_argument("--base-url", default="http://10.10.10.20:8080/v1")
    p.add_argument("--modele", help="id du modele (par defaut : le premier de /v1/models)")
    p.add_argument("--mode", choices=MODES, default="aiorbac")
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
    agent = Agent(llm, PEP(a.agent, a.source, ["heures_ouvrees"], a.dry_run,
                           mode=a.mode))
    print(f"Modele : {llm.modele}")
    etat(agent.pep)
    print("Tapez votre demande (/quit pour sortir).")
    while True:
        try:
            ligne = input("\nvous > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not ligne:
            continue
        if ligne.startswith("/"):
            commande(ligne, agent)
            continue
        print("   (l'agent reflechit...)")
        try:
            r = agent.demander(ligne, sur_etape=afficher_decision)
        except Exception as e:
            print(f"   [erreur] {e}")
            continue
        print(f"agent > {r['reponse']}")
        print(f"   [{resume_chrono(r['chrono'], r['appels_llm'])}]")


if __name__ == "__main__":
    main()
