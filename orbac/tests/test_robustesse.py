"""Le moteur ne repond jamais PERMIT a tort, meme face a des entrees ou politiques anormales."""
import json

import pytest
from conftest import BH, DEMO

from engine import OrbacEngine


@pytest.mark.parametrize("objet", [
    "vendor_db). employ(entreprise,bob,manager",   # injection de fait
    "vendor_db\n", "vendor_db\r\n", " vendor_db",  # caracteres parasites
    "Vendor_db",                                   # majuscule = variable Clingo
    "", "x" * 200,
])
def test_entrees_invalides(moteur, objet):
    r = moteur.decide("entreprise", "bob", "query_supplier", objet, BH)
    assert (r["decision"], r["raison"]) == ("DENY", "entree_invalide")


def test_contexte_invalide(moteur):
    r = moteur.decide("entreprise", "alice", "query_supplier", "vendor_db", ["business_hours). x("])
    assert r["raison"] == "entree_invalide"


def test_politique_absente(tmp_path):
    r = OrbacEngine(tmp_path / "absente.lp", None).decide("entreprise", "alice", "query_supplier",
                                                         "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "erreur_moteur")


def test_politique_syntaxe_invalide(tmp_path):
    f = tmp_path / "p.lp"
    f.write_text("employ(entreprise, alice, manager\n", encoding="utf-8")
    r = OrbacEngine(f, None).decide("entreprise", "alice", "query_supplier", "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "erreur_moteur")


@pytest.mark.parametrize("ligne", [
    "permision(entreprise, comptable, vendor_catalog, search, business_hours).",  # faute de frappe
    "employ(entreprise, bob).",                                                    # mauvaise arite
    "prohibition(entreprise, manager, vendor_catalog, search, business_hours).",  # hors article
])
def test_politique_hors_modele_refusee(tmp_path, ligne):
    f = tmp_path / "p.lp"
    f.write_text(DEMO.read_text(encoding="utf-8") + ligne + "\n", encoding="utf-8")
    m = OrbacEngine(f, None)
    assert m.erreurs_politique
    r = m.decide("entreprise", "alice", "query_supplier", "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "politique_invalide")


def test_reponse_ambigue_refusee(tmp_path):
    f = tmp_path / "p.lp"
    f.write_text(DEMO.read_text(encoding="utf-8") + "{ employ(entreprise, bob, manager) }.\n",
                 encoding="utf-8")
    r = OrbacEngine(f, None).decide("entreprise", "bob", "query_supplier", "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "modele_ambigu")


def test_log_une_ligne_par_decision(tmp_path):
    log = tmp_path / "log.jsonl"
    m = OrbacEngine(DEMO, log)
    m.decide("entreprise", "alice", "query_supplier", "vendor_db", BH)
    m.decide("entreprise", "bob", "query_supplier", "vendor_db", BH)
    lignes = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()]
    assert [l["decision"] for l in lignes] == ["PERMIT", "DENY"]
    assert set(lignes[1]) >= {"timestamp", "org", "sujet", "action", "objet", "contextes",
                              "decision", "raison", "politique_version", "temps_ms"}
    assert lignes[1]["raison"] == "pas_de_permission"


def test_log_impossible_donne_deny(tmp_path):
    d = tmp_path / "dossier"
    d.mkdir()
    r = OrbacEngine(DEMO, d).decide("entreprise", "alice", "query_supplier", "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "log_indisponible")
