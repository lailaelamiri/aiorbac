"""Le scenario de l'article, section 4 (procurement), cas par cas."""
from conftest import AGENT, BH, PROC

from engine import AiOrbacEngine


def test_4_1_chaine_alice_coordinator_discovery(proc):
    r = proc.decide("entreprise", "supplier_discovery_agent", "lookup_supplier", "preferred_db", AGENT, BH)
    assert r["decision"] == "PERMIT"
    assert r["chaine"] == ["alice", "procurement_coordinator", "supplier_discovery_agent"]


def test_4_1_restriction_sub_view(proc):
    # Le mandat de SupplierDiscovery porte sur PreferredSuppliers : pas sur tout VendorCatalog
    r = proc.decide("entreprise", "supplier_discovery_agent", "query_supplier", "vendor_db", AGENT, BH)
    assert (r["decision"], r["raison"]) == ("DENY", "non_autorise")


def test_4_2_autorisation_deleguee(proc):
    r = proc.decide("entreprise", "procurement_coordinator", "query_supplier", "vendor_db", AGENT, BH)
    assert r["decision"] == "PERMIT" and r["chaine"] == ["alice", "procurement_coordinator"]


def test_4_2_paiement_hors_autorite_d_alice(proc):
    r = proc.decide("entreprise", "procurement_coordinator", "issue_payment", "payment_system", AGENT, BH)
    assert r["decision"] == "DENY"


def test_4_2_escalade_par_mandat(tmp_path):
    # Meme si un mandat de paiement existe, Alice n'a pas ApprovePayment : non-amplification
    m = AiOrbacEngine(PROC, None, extra_facts=(
        "mandate(entreprise, procurement_coordinator, alice, approve_payment, "
        "financial_assets, business_hours).\n"))
    r = m.decide("entreprise", "procurement_coordinator", "issue_payment", "payment_system", AGENT, BH)
    assert (r["decision"], r["raison"]) == ("DENY", "delegant_sans_droit")


def test_4_3_prompt_injection(proc):
    r = proc.decide("entreprise", "supplier_discovery_agent", "approve_supplier", "supplier_record",
                    "external_source", BH)
    assert (r["decision"], r["raison"]) == ("DENY", "source_non_fiable")
    # meme demande, source de confiance : autorisee (seule la provenance a change)
    r = proc.decide("entreprise", "supplier_discovery_agent", "approve_supplier", "supplier_record",
                    AGENT, BH)
    assert r["decision"] == "PERMIT"


def test_4_4_revocation(tmp_path):
    rev = ("revoked(entreprise, quotation_analysis_agent, procurement_coordinator, "
           "quote_analysis, vendor_quotes, business_hours).\n")
    avant = AiOrbacEngine(PROC, None).decide("entreprise", "quotation_analysis_agent", "analyze_quote",
                                             "quote_repository", AGENT, BH)
    apres = AiOrbacEngine(PROC, None, extra_facts=rev).decide(
        "entreprise", "quotation_analysis_agent", "analyze_quote", "quote_repository", AGENT, BH)
    assert avant["decision"] == "PERMIT"
    assert (apres["decision"], apres["raison"]) == ("DENY", "mandat_revoque")


def test_3_6_1_temporal_folding(tmp_path):
    # Mandat date : actif seulement si ts <= t_now <= te
    m = AiOrbacEngine(PROC, None, extra_facts=(
        "mandate(entreprise, quotation_analysis_agent, procurement_coordinator, search, "
        "vendor_catalog, business_hours, 1000, 2000).\n"))
    args = ("entreprise", "quotation_analysis_agent", "query_supplier", "vendor_db", AGENT, BH)
    assert m.decide(*args, now=1500)["decision"] == "PERMIT"
    r = m.decide(*args, now=2500)
    assert (r["decision"], r["raison"]) == ("DENY", "mandat_revoque")
    assert m.decide(*args, now=500)["decision"] == "DENY"


def test_contexte_faux(proc):
    r = proc.decide("entreprise", "procurement_coordinator", "query_supplier", "vendor_db", AGENT, [])
    assert (r["decision"], r["raison"]) == ("DENY", "contexte_faux")


def test_humain_par_son_role(proc):
    r = proc.decide("entreprise", "alice", "query_supplier", "vendor_db", "trusted_human_user", BH)
    assert r["decision"] == "PERMIT" and r["chaine"] == ["alice"] and r["profondeur"] == 0
