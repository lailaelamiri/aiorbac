"""Proprietes du modele (confinement, une raison par refus) et robustesse du moteur."""
import json

import pytest
from conftest import HO, HUMAIN, LAB

from engine import AiOrbacEngine
from generator import NOW, autorites, demandes, generer


def test_une_raison_par_refus_et_trace_par_permit(tmp_path):
    for seed in range(3):
        p = generer(300, 8, seed)
        f = tmp_path / f"p{seed}.lp"
        f.write_text(p.vers_lp(), encoding="utf-8")
        for r in AiOrbacEngine(f, None).decide_many(demandes(p, 400, seed), now=NOW):
            if r["decision"] == "PERMIT":
                assert r["raison"] is None and r["chaine"][-1] == r["agent"]
                assert len(r["chaine"]) == r["profondeur"] + 1
            else:
                assert r["raison"] and r["raison"] != "erreur_moteur" and r["chaine"] == []


def test_confinement_sur_les_traces(tmp_path):
    from bench import confinement_ok
    p = generer(1000, 10, seed=7)
    f = tmp_path / "p.lp"
    f.write_text(p.vers_lp(), encoding="utf-8")
    info = autorites(p, NOW)
    lot = demandes(p, 800, seed=3)
    for d, r in zip(lot, AiOrbacEngine(f, None).decide_many(lot, now=NOW)):
        if r["decision"] == "PERMIT":
            assert confinement_ok(p, d, r["chaine"], info), (d, r["chaine"])


def test_boucle_de_delegation_termine(tmp_path):
    # A -> B -> A : le calcul doit terminer et ne rien autoriser de plus
    m = AiOrbacEngine(LAB, None, extra_facts=(
        "mandate(lab, agent_x, agent_y, lire_annuaire, annuaire_ad, heures_ouvrees).\n"
        "mandate(lab, agent_y, agent_x, lire_annuaire, annuaire_ad, heures_ouvrees).\n"))
    r = m.decide("lab", "agent_x", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "delegant_sans_droit")


@pytest.mark.parametrize("agent", ["agent_a). employ(lab,agent_a,domain_admin", "agent_a\n",
                                   "Agent_a", " agent_a", ""])
def test_entrees_invalides(lab, agent):
    r = lab.decide("lab", agent, "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "entree_invalide")


def test_source_falsifiee_invalide(lab):
    r = lab.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", "trusted_human_user). x(", HO)
    assert r["raison"] == "entree_invalide"


@pytest.mark.parametrize("ligne", ["employ(lab, agent_a).", "mandat(lab, a, b, c, d, e).",
                                   "prohibition(lab, helpdesk, annuaire_ad, lire_annuaire, heures_ouvrees)."])
def test_politique_hors_modele(ligne):
    m = AiOrbacEngine(LAB, None, extra_facts=ligne + "\n")
    r = m.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "politique_invalide")


def test_politique_absente(tmp_path):
    r = AiOrbacEngine(tmp_path / "x.lp", None).decide("lab", "agent_a", "get_aduser", "dc01_annuaire",
                                                     HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "erreur_moteur")


def test_log_avec_trace(tmp_path):
    log = tmp_path / "log.jsonl"
    m = AiOrbacEngine(LAB, log)
    m.decide("lab", "agent_c", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    m.decide("lab", "agent_d", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    l1, l2 = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    assert l1["decision"] == "PERMIT" and l1["chaine"] == ["user_win01", "agent_a", "agent_b", "agent_c"]
    assert l2["decision"] == "DENY" and l2["raison"] == "profondeur_depassee"
    assert set(l1) >= {"timestamp", "t_now", "org", "agent", "action", "objet", "source", "contextes",
                       "decision", "raison", "chaine", "profondeur", "politique_version", "temps_ms"}


def test_lot_egal_unitaire(lab):
    cas = [("agent_a", "get_aduser", "dc01_annuaire", HUMAIN, HO),
           ("agent_a", "get_aduser", "dc01_annuaire", HUMAIN, []),          # meme cle, autre contexte
           ("agent_c", "get_aduser", "dc01_annuaire", "external_source", HO),
           ("agent_b", "add_adgroupmember", "dc01_groupe_domain_admins", HUMAIN, HO)]
    lot = [{"org": "lab", "agent": a, "action": b, "objet": c, "source": s, "contextes": x}
           for a, b, c, s, x in cas]
    groupe = [(r["decision"], r["raison"]) for r in lab.decide_many(lot)]
    seul = [(r["decision"], r["raison"]) for r in (lab.decide("lab", *c) for c in cas)]
    assert groupe == seul
