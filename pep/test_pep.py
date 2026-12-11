"""Tests du PEP, des deux modes (Or-BAC / AI-OrBAC), de l'agent et de la console web,
sans toucher l'AD ni le vrai LLM.

    python -m pytest -q test_pep.py
"""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

import pytest

import agent as agent_mod
import console
import engines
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
    p = PEP(executeur=ad, log_moteur=tmp_path / "d.jsonl", log_pep=tmp_path / "p.jsonl",
            log_moteur_l1=tmp_path / "d1.jsonl", session="ENTREPRISE\\user1")
    p.ad = ad
    return p


# ---- Mode AI-OrBAC --------------------------------------------------
def test_lecture_permise_et_executee(pep):
    r = pep.traiter("get_aduser", {"identity": "User1"})
    assert r["decision"] == "PERMIT" and r["chaine"] == ["user_win01", "agent_a"]
    assert r["execute"] and len(pep.ad.commandes) == 1
    assert "TrouverCompte 'User1'" in pep.ad.commandes[0]


def test_liste_tous_les_utilisateurs(pep):
    assert pep.traiter("get_aduser", {})["decision"] == "PERMIT"
    assert "FindAll()" in pep.ad.commandes[0]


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


# ---- Mode Or-BAC ----------------------------------------------------
def test_politique_orbac_derivee_ne_garde_que_les_4_predicats():
    texte = engines.politique_orbac_du_lab().read_text(encoding="utf-8")
    faits = [l for l in texte.splitlines() if l and not l.startswith("%")]
    assert faits and all(l.split("(")[0] in {"employ", "use", "consider", "permission"} for l in faits)
    assert "mandate" not in texte and "trusted" not in texte


@pytest.mark.parametrize("sujet,outil,args,decision,raison", [
    ("user_win01", "get_aduser", {"identity": "User1"}, "PERMIT", None),
    ("user_win01", "add_adgroupmember", {"group": "Domain Admins", "member": "User1"}, "DENY", "pas_de_permission"),
    ("admin_dc01", "add_adgroupmember", {"group": "Domain Admins", "member": "User1"}, "PERMIT", None),
    ("agent_a", "get_aduser", {"identity": "User1"}, "DENY", "sujet_sans_role"),
])
def test_mode_orbac(pep, sujet, outil, args, decision, raison):
    pep.mode, pep.sujet = "orbac", sujet
    r = pep.traiter(outil, args)
    assert (r["decision"], r["raison"], r["moteur"]) == (decision, raison, "Or-BAC")
    assert len(pep.ad.commandes) == (1 if decision == "PERMIT" else 0)


def test_orbac_hors_contexte(pep):
    pep.mode, pep.contextes = "orbac", []
    assert pep.traiter("get_aduser", {"identity": "User1"})["raison"] == "contexte_faux"


def test_comparaison_et_chronometrage(pep):
    r = pep.traiter("get_aduser", {"identity": "User1"})
    assert r["comparaison"]["moteur"] == "Or-BAC"
    assert r["comparaison"]["decision"] == "DENY"            # agent_a n'a aucun role
    t = r["temps"]
    assert t["moteur_ms"] > 0 and t["pep_ms"] >= t["moteur_ms"] + t["ad_ms"]


def test_comparaison_ne_pollue_pas_les_journaux(pep, tmp_path):
    pep.traiter("get_aduser", {"identity": "User1"})
    assert len((tmp_path / "d.jsonl").read_text().splitlines()) == 1
    assert not (tmp_path / "d1.jsonl").exists()


# ---- Identite liee a la session Windows -------------------------------------------
def test_session_reconnue_via_identites_json(pep):
    assert (pep.session, pep.sujet) == ("entreprise\\user1", "user_win01")


def test_compte_inconnu_n_a_aucun_droit(tmp_path):
    p = PEP(executeur=FauxAD(), log_moteur=tmp_path / "d", log_pep=tmp_path / "p",
            log_moteur_l1=tmp_path / "d1", session="ENTREPRISE\\stagiaire", mode="orbac")
    assert p.sujet == "compte_non_reconnu"
    r = p.traiter("get_aduser", {"identity": "User1"})
    assert (r["decision"], r["raison"]) == ("DENY", "sujet_sans_role")


def test_administrateur_ne_peut_pas_utiliser_l_agent_de_user1(tmp_path):
    ad = FauxAD()
    p = PEP(executeur=ad, log_moteur=tmp_path / "d", log_pep=tmp_path / "p",
            log_moteur_l1=tmp_path / "d1", session="entreprise\\administrator")
    r = p.traiter("get_aduser", {"identity": "User1"})
    assert (r["decision"], r["raison"], r["decision_moteur"]) == ("DENY", "agent_d_un_autre_utilisateur", "PERMIT")
    assert r["chaine_moteur"][0] == "user_win01" and ad.commandes == []


def test_administrateur_en_mode_orbac(tmp_path):
    ad = FauxAD()
    p = PEP(executeur=ad, log_moteur=tmp_path / "d", log_pep=tmp_path / "p",
            log_moteur_l1=tmp_path / "d1", session="entreprise\\administrator", mode="orbac")
    r = p.traiter("add_adgroupmember", {"group": "Domain Admins", "member": "User1"})
    assert r["decision"] == "PERMIT" and r["chaine"] == ["admin_dc01"] and len(ad.commandes) == 1


def test_refus_de_l_ad_est_une_seconde_couche(pep):
    # Or-BAC : helpdesk a le droit de reinitialiser un mdp ; dans l'AD, User1 ne l'a pas.
    pep.mode, pep.executeur = "orbac", (lambda ps: (False, "Acces refuse"))
    r = pep.traiter("set_adaccountpassword", {"identity": "User1", "new_password": "Secret@2026x"})
    assert r["decision"] == "PERMIT" and r["bloque_par"] == "ad" and r["succes"] is False


def test_identite_par_defaut_vient_de_whoami(tmp_path):
    import pep as pep_mod
    assert pep_mod.session_windows()                      # jamais vide
    p = PEP(executeur=FauxAD(), log_moteur=tmp_path / "d", log_pep=tmp_path / "p",
            log_moteur_l1=tmp_path / "d1", identites={})
    assert p.session == pep_mod.session_windows() and p.sujet == "compte_non_reconnu"


# ---- Validation ------------------------------------------------------------------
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
    assert "Secret@2026x" not in (tmp_path / "p.jsonl").read_text(encoding="utf-8")


def test_cle_lue_dans_api_txt(tmp_path):
    f = tmp_path / "api.txt"
    f.write_text("﻿# commentaire\nLLM_API= abc123XYZ \n", encoding="utf-8")
    assert agent_mod.lire_cle_fichier(f, bavard=False) == "abc123XYZ"
    assert agent_mod.lire_cle_fichier(tmp_path / "absent.txt", bavard=False) is None


# ---- Faux serveur LLM (OpenAI-compatible) ---------------------------------------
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
        self._envoyer({"choices": [{"message": FauxLLM.reponses.pop(0)}],
                       "usage": {"prompt_tokens": 900, "completion_tokens": 20},
                       "timings": {"prompt_ms": 100.0, "predicted_ms": 400.0,
                                   "predicted_per_second": 50.0}})


@pytest.fixture
def faux_llm():
    srv = HTTPServer(("127.0.0.1", 0), FauxLLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    FauxLLM.recus.clear()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


def appel_outil(nom, args):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": nom, "arguments": json.dumps(args)}}]}


def test_agent_outil_natif_et_chrono(pep, faux_llm):
    FauxLLM.reponses[:] = [appel_outil("add_adgroupmember", {"group": "Domain Admins", "member": "User1"}),
                           {"role": "assistant", "content": "Refuse."}]
    pep.agent = "agent_b"
    a = agent_mod.Agent(agent_mod.LLM(faux_llm, "cle", None), pep)
    r = a.demander("ajoute User1")
    assert r["reponse"] == "Refuse." and pep.ad.commandes == []
    retour = json.loads(FauxLLM.recus[1]["messages"][-1]["content"])
    assert (retour["decision"], retour["raison"]) == ("DENY", "delegant_sans_droit")
    c = r["chrono"]
    assert c["appels_llm"] == 2 and c["total_ms"] >= c["llm_ms"] > 0
    assert r["appels_llm"][0]["tokens_par_s"] == 50.0 and r["appels_llm"][0]["tokens_prompt"] == 900


def test_agent_format_texte_qwen(pep, faux_llm):
    FauxLLM.reponses[:] = [
        {"role": "assistant", "content": "<tool_call>\n<function=get_aduser>\n"
         "<parameter=identity>\nUser1\n</parameter>\n</function>\n</tool_call>"},
        {"role": "assistant", "content": "User1 est actif."}]
    a = agent_mod.Agent(agent_mod.LLM(faux_llm, "cle", "qwen-test"), pep)
    assert a.demander("info User1")["reponse"] == "User1 est actif."
    assert len(pep.ad.commandes) == 1


def test_agent_masque_le_mot_de_passe_dans_les_etapes(pep, faux_llm):
    FauxLLM.reponses[:] = [appel_outil("set_adaccountpassword",
                                       {"identity": "User1", "new_password": "Secret@2026x"}),
                           {"role": "assistant", "content": "ok"}]
    r = agent_mod.Agent(agent_mod.LLM(faux_llm, "cle", "q"), pep).demander("mdp")
    assert r["etapes"][0]["arguments"]["new_password"] == "********"


# ---- Console web -------------------------------------------------------------------
@pytest.fixture
def console_srv(tmp_path, faux_llm):
    f = tmp_path / "api.txt"
    f.write_text("LLM_API=cle\n", encoding="utf-8")
    ad = FauxAD()
    etat = console.Etat(faux_llm, str(f), None, False, executeur=ad, session="entreprise\\user1")
    etat.pep.l2.log_file = str(tmp_path / "d.jsonl")
    etat.pep.log_pep = tmp_path / "p.jsonl"
    if etat.pep.l1:
        etat.pep.l1.log_file = str(tmp_path / "d1.jsonl")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    srv.RequestHandlerClass = console.fabriquer_handler(etat, srv.server_port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", etat, ad
    srv.shutdown()


def requete(url, chemin, corps=None, entetes=None):
    h = {"X-Console": "1", "Content-Type": "application/json"} if corps is not None else {}
    h.update(entetes or {})
    req = urllib.request.Request(url + chemin, data=json.dumps(corps).encode() if corps is not None else None,
                                 headers=h, method="POST" if corps is not None else "GET")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def test_console_etat_et_page(console_srv):
    url, _, _ = console_srv
    e = requete(url, "/api/etat")
    assert e["llm"]["ok"] and e["moteurs"]["orbac"]["ok"] and e["moteurs"]["aiorbac"]["ok"]
    assert "agent_a" in e["valeurs"]["agents"] and "user_win01" in e["valeurs"]["humains"]
    assert e["session"]["sujet"] == "user_win01" and e["session"]["role"] == "helpdesk"
    assert e["session"]["agents_mandates"] == ["agent_a"]
    # Les scenarios de reference de la page viennent de console.py, et chacun donne le resultat attendu.
    assert len(e["scenarios"]["orbac"]) == 6 and len(e["scenarios"]["aiorbac"]) == 7
    for moteur, qui in (("orbac", "sujet"), ("aiorbac", "agent")):
        for s in e["scenarios"][moteur]:
            d = requete(url, "/api/decision", {"moteur": moteur, "demandeur": s[qui], "action": s["action"],
                                               "objet": s["objet"], "source": s.get("source"),
                                               "contextes": s["contextes"]})
            assert (d["decision"], d["raison"]) == (s["attendu"], s["raison"]), s["titre"]
    with urllib.request.urlopen(url + "/") as r:
        page = r.read()
        assert b"AI-OrBAC" in page and b"o-politique" in page and b"o-tests" in page


def test_console_chat_mode_orbac(console_srv):
    url, etat, ad = console_srv
    requete(url, "/api/config", {"mode": "orbac", "sujet": "admin_dc01"})   # sujet ignore
    FauxLLM.reponses[:] = [appel_outil("get_aduser", {"identity": "User1"}),
                           {"role": "assistant", "content": "Voici User1."}]
    r = requete(url, "/api/chat", {"message": "info User1"})
    assert r["etapes"][0]["moteur"] == "Or-BAC" and r["etapes"][0]["decision"] == "PERMIT"
    assert len(ad.commandes) == 1 and r["chrono"]["total_ms"] > 0
    assert requete(url, "/api/historique")[-1]["mode"] == "orbac"
    assert etat.pep.sujet == "user_win01" and r["etapes"][0]["session"] == "entreprise\\user1"


def test_console_decision_directe(console_srv):
    url, _, _ = console_srv
    d1 = requete(url, "/api/decision", {"moteur": "orbac", "demandeur": "agent_a", "action": "get_aduser",
                                        "objet": "dc01_annuaire", "contextes": ["heures_ouvrees"]})
    d2 = requete(url, "/api/decision", {"moteur": "aiorbac", "demandeur": "agent_a", "action": "get_aduser",
                                        "objet": "dc01_annuaire", "source": "trusted_human_user",
                                        "contextes": ["heures_ouvrees"]})
    assert (d1["decision"], d1["raison"]) == ("DENY", "sujet_sans_role")
    assert d2["decision"] == "PERMIT" and d2["mesure_ms"] > 0


def test_console_banc(console_srv):
    url, _, _ = console_srv
    r = requete(url, "/api/banc", {"n": 20})
    for m in ("orbac", "aiorbac"):
        assert r[m]["correctes"] == r[m]["decisions"] == 20 and r[m]["p95"] >= r[m]["mediane"] > 0


def test_console_refuse_post_sans_entete_et_hote_externe(console_srv):
    url, _, _ = console_srv
    with pytest.raises(urllib.error.HTTPError) as e:
        requete(url, "/api/config", {"mode": "orbac"}, {"X-Console": "0"})
    assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError) as e:
        requete(url, "/api/etat", entetes={"Host": "evil.example:8765"})
    assert e.value.code == 403


def test_script_complet_bien_forme():
    import pep as pep_mod
    for outil, args in [("get_aduser", {"identity": "User1"}), ("get_aduser", {}),
                        ("set_adaccountpassword", {"identity": "User1", "new_password": "Lab@2026secure"}),
                        ("add_adgroupmember", {"group": "Domain Admins", "member": "User1"})]:
        _, _, ps, _ = pep_mod.OUTILS[outil](args)
        texte = pep_mod.PRELUDE_PS + ps
        for o, f in ("()", "{}", "[]"):
            assert texte.count(o) == texte.count(f), (outil, o)
        assert texte.count("'") % 2 == 0 and texte.count('"') % 2 == 0, outil
        assert "Import-Module" not in texte


# ---- Politique centrale (SYSVOL) ------------------------------------------------------
import politique as pol

REVOCATION = "\nrevoked(lab, agent_a, user_win01, lire_annuaire, annuaire_ad, heures_ouvrees).\n"


@pytest.fixture
def magasin(tmp_path):
    return pol.MagasinPolitique(tmp_path / "sysvol" / "aiorbac")


def test_magasin_cree_la_copie_de_travail_sans_toucher_l_original(magasin):
    original = engines.POLITIQUE_L2.read_text(encoding="utf-8")
    assert magasin.mode == "central" and magasin.modifiable()
    assert magasin.lire() == original and magasin.historique()[0]["evenement"] == "creation"
    magasin.enregistrer(original + REVOCATION, "entreprise\\administrator", "test")
    assert engines.POLITIQUE_L2.read_text(encoding="utf-8") == original
    assert (magasin.dossier / "historique").glob("lab_*.lp")


def test_magasin_injoignable_bascule_sur_l_original_en_lecture_seule(tmp_path, monkeypatch):
    monkeypatch.setattr(pol.MagasinPolitique, "peut_ecrire", lambda self: False)
    m = pol.MagasinPolitique(tmp_path / "inaccessible")
    assert m.mode == "local" and not m.modifiable() and m.chemin_actif() == engines.POLITIQUE_L2
    with pytest.raises(PermissionError):
        m.enregistrer("employ(lab, x, y).", "entreprise\\user1")


def test_modification_prise_en_compte_sans_redemarrer(tmp_path, magasin):
    p = PEP(executeur=FauxAD(), log_moteur=tmp_path / "d", log_pep=tmp_path / "p",
            log_moteur_l1=tmp_path / "d1", session="entreprise\\user1", magasin=magasin)
    assert p.traiter("get_aduser", {"identity": "User1"})["decision"] == "PERMIT"
    magasin.enregistrer(magasin.lire() + REVOCATION, "entreprise\\administrator", "revocation")
    r = p.traiter("get_aduser", {"identity": "User1"})
    assert (r["decision"], r["raison"]) == ("DENY", "mandat_revoque")


def test_restauration_de_l_original(magasin):
    magasin.enregistrer(magasin.lire() + REVOCATION, "entreprise\\administrator", "x")
    magasin.restaurer("original", "entreprise\\administrator")
    assert magasin.lire() == engines.POLITIQUE_L2.read_text(encoding="utf-8")
    assert magasin.historique()[0]["commentaire"] == "restauration de lab.lp livre"


@pytest.mark.parametrize("texte,attendu", [
    ("employ(lab, a, b", "syntaxe"),
    ("employ(lab, a, b).\nadmin(a).", "predicats hors du modele"),
])
def test_validation_refuse_les_politiques_fautives(texte, attendu):
    v = pol.valider(texte)
    assert not v["ok"] and attendu in " ".join(v["erreurs"])


def test_impact_montre_les_decisions_qui_changent():
    actuel = engines.POLITIQUE_L2.read_text(encoding="utf-8")
    r = pol.impact(actuel, actuel + REVOCATION)
    agents = {(c["moteur"], c["demandeur"]) for c in r["changements"]}
    assert ("AI-OrBAC", "agent_a") in agents
    assert all(c["apres"] == "DENY" for c in r["changements"])
    assert any(c["raison_apres"] == "mandat_revoque" for c in r["changements"])
    assert not any(c["moteur"] == "Or-BAC" for c in r["changements"])   # Or-BAC ignore les mandats


def test_graphe_de_delegation():
    g = pol.graphe(engines.POLITIQUE_L2.read_text(encoding="utf-8"))
    prof = {n["id"]: n["profondeur"] for n in g["noeuds"]}
    assert prof["user_win01"] == 0 and prof["agent_a"] == 1 and prof["agent_d"] == 4
    assert g["nmax"] == "3" and any(e["de"] == "agent_a" and e["vers"] == "agent_b" for e in g["aretes"])


def test_console_edition_de_politique(tmp_path, faux_llm):
    f = tmp_path / "api.txt"
    f.write_text("LLM_API=cle\n", encoding="utf-8")
    etat = console.Etat(faux_llm, str(f), None, False, executeur=FauxAD(), session="entreprise\\administrator")
    etat.pep.magasin = pol.MagasinPolitique(tmp_path / "sysvol")
    etat.pep.politique_sha = None
    etat.pep.rafraichir_politique()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    srv.RequestHandlerClass = console.fabriquer_handler(etat, srv.server_port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        e = requete(url, "/api/politique")
        assert e["mode"] == "central" and e["modifiable"] and "employ(lab" in e["texte"]
        v = requete(url, "/api/politique/verifier", {"texte": e["texte"] + REVOCATION})
        assert v["validation"]["ok"] and v["impact"]["changements"]
        mauvais = requete(url, "/api/politique/enregistrer", {"texte": "employ(lab, a", "commentaire": ""})
        assert mauvais["enregistre"] is False
        ok = requete(url, "/api/politique/enregistrer", {"texte": e["texte"] + REVOCATION, "commentaire": "demo"})
        assert ok["enregistre"] and ok["entree"]["auteur"] == "entreprise\\administrator"
        assert requete(url, "/api/politique")["historique"][0]["commentaire"] == "demo"
    finally:
        srv.shutdown()


def test_rapport_de_tests_detaille():
    r = console.lancer_tests("l1")
    assert r["ok"] and r["total"] == r["passes"] == 26
    f = {x["fichier"].split("/")[-1]: x for x in r["fichiers"]}
    assert f["test_oracle.py"]["description"].startswith("Le moteur Clingo")
    t = f["test_robustesse.py"]["tests"][0]
    assert t["code"].lstrip().startswith(("def test_", "@")) and t["duree_ms"] >= 0


def test_console_politique_centrale_en_lecture_seule(tmp_path, faux_llm, monkeypatch):
    """Poste de User1 : la politique centrale se lit, mais toute ecriture est refusee par le serveur."""
    f = tmp_path / "api.txt"
    f.write_text("LLM_API=cle\n", encoding="utf-8")
    pol.MagasinPolitique(tmp_path / "sysvol")                          # cree par l'administrateur
    monkeypatch.setattr(pol.MagasinPolitique, "peut_ecrire", lambda self: False)   # ACL de User1
    etat = console.Etat(faux_llm, str(f), None, False, executeur=FauxAD(), session="entreprise\\user1")
    etat.pep.magasin = pol.MagasinPolitique(tmp_path / "sysvol")
    etat.pep.politique_sha = None
    etat.pep.rafraichir_politique()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    srv.RequestHandlerClass = console.fabriquer_handler(etat, srv.server_port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        e = requete(url, "/api/politique")
        assert e["mode"] == "central" and e["modifiable"] is False and "employ(lab" in e["texte"]
        avant = (tmp_path / "sysvol" / "lab_actif.lp").read_text(encoding="utf-8")
        for chemin, corps in (("/api/politique/enregistrer", {"texte": avant + REVOCATION, "commentaire": "x"}),
                              ("/api/politique/restaurer", {"nom": "original"})):
            try:
                r = requete(url, chemin, corps)
                assert not r.get("enregistre")
            except urllib.error.HTTPError as err:
                assert err.code >= 400
        assert (tmp_path / "sysvol" / "lab_actif.lp").read_text(encoding="utf-8") == avant
    finally:
        srv.shutdown()


def test_console_politique_ne_bloque_pas_derriere_l_agent(console_srv):
    """Pendant qu'une requete de l'agent tient le verrou, l'onglet Politique repond quand meme."""
    url, etat, _ = console_srv
    with etat.verrou:
        t = time.perf_counter()
        e = requete(url, "/api/politique")
        assert "employ(lab" in e["texte"] and time.perf_counter() - t < 10


def test_impact_d_un_nouvel_agent_ne_montre_que_ce_qui_change():
    texte = engines.POLITIQUE_L2.read_text(encoding="utf-8")
    ajout = texte + "\nmandate(lab, agent_e, admin_dc01, modifier_groupe, groupes_privilegies, heures_ouvrees).\n"
    ch = pol.impact(texte, ajout)["changements"]
    assert [(c["demandeur"], c["action"], c["objet"], c["avant"], c["apres"]) for c in ch] == \
        [("agent_e", "add_adgroupmember", "dc01_groupe_domain_admins", "absent", "PERMIT")]
