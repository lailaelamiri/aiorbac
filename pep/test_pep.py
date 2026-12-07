"""Tests du PEP et de la boucle de chat, sans toucher l'AD ni le vrai LLM.

    python -m pytest -q test_pep.py
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import agent_chat
from pep import PEP


class FauxAD:
    def __init__(self):
        self.commandes = []

    def __call__(self, script):
        self.commandes.append(script)
        return True, '{"SamAccountName": "User1"}'


@pytest.fixture
def pep(tmp_path):
    ad = FauxAD()
    p = PEP(executeur=ad, log_moteur=tmp_path / "d.jsonl", log_pep=tmp_path / "p.jsonl")
    p.ad = ad
    return p


def test_lecture_permise_et_executee(pep):
    r = pep.traiter("get_aduser", {"identity": "User1"})
    assert r["decision"] == "PERMIT" and r["chaine"] == ["user_win01", "agent_a"]
    assert r["execute"] and len(pep.ad.commandes) == 1
    assert "Get-ADUser -Identity 'User1'" in pep.ad.commandes[0]


def test_liste_tous_les_utilisateurs(pep):
    assert pep.traiter("get_aduser", {})["decision"] == "PERMIT"
    assert "-Filter *" in pep.ad.commandes[0]


def test_escalade_refusee_et_rien_execute(pep):
    pep.agent = "agent_b"
    r = pep.traiter("add_adgroupmember", {"group": "Domain Admins", "member": "User1"})
    assert (r["decision"], r["raison"]) == ("DENY", "delegant_sans_droit")
    assert pep.ad.commandes == []


def test_agent_a_ne_peut_pas_modifier_un_groupe(pep):
    r = pep.traiter("add_adgroupmember", {"group": "Domain Admins", "member": "User1"})
    assert r["decision"] == "DENY" and pep.ad.commandes == []


def test_groupe_inconnu_de_la_politique_refuse(pep):
    r = pep.traiter("add_adgroupmember", {"group": "Comptabilite", "member": "User1"})
    assert r["decision"] == "DENY" and pep.ad.commandes == []


@pytest.mark.parametrize("agent,source,ctx,raison", [
    ("agent_d", "trusted_human_user", ["heures_ouvrees"], "profondeur_depassee"),
    ("agent_a", "external_source", ["heures_ouvrees"], "source_non_fiable"),
    ("agent_a", "trusted_human_user", [], "contexte_faux"),
    ("agent_x", "trusted_human_user", ["heures_ouvrees"], "non_autorise"),
])
def test_raisons_de_refus(pep, agent, source, ctx, raison):
    pep.agent, pep.source, pep.contextes = agent, source, ctx
    r = pep.traiter("get_aduser", {"identity": "User1"})
    assert (r["decision"], r["raison"]) == ("DENY", raison) and pep.ad.commandes == []


@pytest.mark.parametrize("outil,args", [
    ("get_aduser", {"identity": "User1'; Remove-ADUser x; '"}),
    ("get_aduser", {"identity": "User1;whoami"}),
    ("set_adaccountpassword", {"identity": "User1", "new_password": "abc$(whoami)xyz"}),
    ("add_adgroupmember", {"group": "Domain Admins", "member": "a`b"}),
    ("format_c", {}),
    ("get_aduser", None),
])
def test_injection_refusee_avant_le_moteur(pep, outil, args):
    r = pep.traiter(outil, args)
    assert (r["decision"], r["raison"]) == ("DENY", "entree_invalide") and pep.ad.commandes == []


def test_dry_run_n_execute_rien(pep):
    pep.dry_run = True
    r = pep.traiter("get_aduser", {"identity": "User1"})
    assert r["decision"] == "PERMIT" and not r["execute"] and pep.ad.commandes == []


def test_mot_de_passe_absent_du_journal(pep, tmp_path):
    pep.traiter("set_adaccountpassword", {"identity": "User1", "new_password": "Secret@2026x"})
    journal = (tmp_path / "p.jsonl").read_text(encoding="utf-8")
    assert "Secret@2026x" not in journal


# ---- Boucle de chat avec un faux serveur OpenAI-compatible ----------------------
class FauxLLM(BaseHTTPRequestHandler):
    reponses, recus = [], []

    def log_message(self, *a):
        pass

    def _envoyer(self, corps):
        b = json.dumps(corps).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._envoyer({"data": [{"id": "qwen-test"}]})

    def do_POST(self):
        corps = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FauxLLM.recus.append(corps)
        self._envoyer({"choices": [{"message": FauxLLM.reponses.pop(0)}]})


@pytest.fixture
def faux_llm():
    srv = HTTPServer(("127.0.0.1", 0), FauxLLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    FauxLLM.recus.clear()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


def test_boucle_outil_natif(pep, faux_llm):
    FauxLLM.reponses[:] = [
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function",
         "function": {"name": "add_adgroupmember",
                      "arguments": json.dumps({"group": "Domain Admins", "member": "User1"})}}]},
        {"role": "assistant", "content": "Refuse : le delegant n'a pas ce droit."}]
    pep.agent = "agent_b"
    llm = agent_chat.LLM(faux_llm, "cle", None)
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "ajoute User1"}]
    assert agent_chat.tour(llm, pep, msgs) == "Refuse : le delegant n'a pas ce droit."
    retour = json.loads(FauxLLM.recus[1]["messages"][-1]["content"])
    assert (retour["decision"], retour["raison"]) == ("DENY", "delegant_sans_droit")
    assert pep.ad.commandes == [] and FauxLLM.recus[0]["tools"]


def test_boucle_outil_format_texte_qwen(pep, faux_llm):
    FauxLLM.reponses[:] = [
        {"role": "assistant", "content": "<tool_call>\n<function=get_aduser>\n"
         "<parameter=identity>\nUser1\n</parameter>\n</function>\n</tool_call>"},
        {"role": "assistant", "content": "User1 est actif."}]
    llm = agent_chat.LLM(faux_llm, "cle", "qwen-test")
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "info User1"}]
    assert agent_chat.tour(llm, pep, msgs) == "User1 est actif."
    assert len(pep.ad.commandes) == 1 and "'User1'" in pep.ad.commandes[0]


def test_cle_lue_dans_api_txt(tmp_path):
    f = tmp_path / "api.txt"
    f.write_text("﻿# commentaire\nLLM_API= abc123XYZ \n", encoding="utf-8")
    assert agent_chat.lire_cle_fichier(f) == "abc123XYZ"
    assert agent_chat.lire_cle_fichier(tmp_path / "absent.txt") is None
    (tmp_path / "vide.txt").write_text("AUTRE=1\n", encoding="utf-8")
    assert agent_chat.lire_cle_fichier(tmp_path / "vide.txt") is None
