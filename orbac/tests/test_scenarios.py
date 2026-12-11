"""Scenarios Or-BAC (article, sections 2 et 4.1)."""
import pytest
from conftest import BH

SCENARIOS = [
    # nom, sujet, action, objet, contextes, decision, raison
    ("O1 exemple de l'article : Alice cherche un fournisseur", "alice", "query_supplier", "vendor_db",
     BH, "PERMIT", None),
    ("O2 role sans cette permission", "bob", "query_supplier", "vendor_db", BH, "DENY", "pas_de_permission"),
    ("O3 action hors de la permission", "alice", "issue_payment", "payment_system", BH,
     "DENY", "pas_de_permission"),
    ("O4 contexte faux (hors business_hours)", "alice", "query_supplier", "vendor_db", [],
     "DENY", "contexte_faux"),
    ("O5 sujet sans role", "inconnu", "query_supplier", "vendor_db", BH, "DENY", "sujet_sans_role"),
    ("O6 autre role, autre vue", "bob", "issue_payment", "payment_system", BH, "PERMIT", None),
    ("O7 objet hors de la vue", "alice", "query_supplier", "payment_system", BH,
     "DENY", "pas_de_permission"),
]


@pytest.mark.parametrize("nom,sujet,action,objet,ctx,decision,raison", SCENARIOS)
def test_scenario(moteur, nom, sujet, action, objet, ctx, decision, raison):
    r = moteur.decide("entreprise", sujet, action, objet, ctx)
    assert (r["decision"], r["raison"]) == (decision, raison), nom


def test_mauvaise_organisation(moteur):
    r = moteur.decide("autre_org", "alice", "query_supplier", "vendor_db", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "sujet_sans_role")


def test_lot_egal_unitaire(moteur):
    lot = [{"org": "entreprise", "sujet": s, "action": a, "objet": o, "contextes": c}
           for _, s, a, o, c, _, _ in SCENARIOS]
    assert [(r["decision"], r["raison"]) for r in moteur.decide_many(lot)] == \
           [(d, r) for *_, d, r in SCENARIOS]
