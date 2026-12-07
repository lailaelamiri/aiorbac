"""Les 8 tests demandes par les encadrants, joues sur la politique du lab
(utilisateur de PC-WIN01, agents du LXC 200, objets de DC01)."""
from conftest import HO, HUMAIN, LAB

from engine import AiOrbacEngine


def test_1_delegation_valide(lab):
    # user_win01 delegue a agent_a la lecture de l'annuaire de DC01
    r = lab.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert r["decision"] == "PERMIT"
    assert r["chaine"] == ["user_win01", "agent_a"] and r["profondeur"] == 1


def test_2_permission_non_deleguee(lab):
    # user_win01 a le droit de reinitialiser un mot de passe, mais ne l'a pas delegue
    r = lab.decide("lab", "agent_a", "set_adaccountpassword", "dc01_comptes", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "non_autorise")


def test_3_escalade_de_privileges(lab):
    # agent_a delegue a agent_b "modifier les groupes privilegies", droit qu'il ne possede pas
    r = lab.decide("lab", "agent_b", "add_adgroupmember", "dc01_groupe_domain_admins", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "delegant_sans_droit")


def test_4_delegation_multi_agents(lab):
    # user_win01 -> agent_a -> agent_b -> agent_c
    r = lab.decide("lab", "agent_c", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert r["decision"] == "PERMIT"
    assert r["chaine"] == ["user_win01", "agent_a", "agent_b", "agent_c"] and r["profondeur"] == 3


def test_5_profondeur_depassee(lab):
    # agent_d est a la profondeur 4 > nmax(lab, 3)
    r = lab.decide("lab", "agent_d", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    assert (r["decision"], r["raison"]) == ("DENY", "profondeur_depassee")


def test_6_source_non_fiable(lab):
    r = lab.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", "external_source", HO)
    assert (r["decision"], r["raison"]) == ("DENY", "source_non_fiable")
    r = lab.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", "unknown_source", HO)
    assert r["raison"] == "source_non_fiable"


def test_7_delegation_revoquee(tmp_path):
    rev = "revoked(lab, agent_b, agent_a, lire_annuaire, annuaire_ad, heures_ouvrees).\n"
    m = AiOrbacEngine(LAB, tmp_path / "log.jsonl", extra_facts=rev)
    assert m.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", HUMAIN, HO)["decision"] == "PERMIT"
    for ag in ("agent_b", "agent_c"):                       # effet en cascade sur la chaine
        r = m.decide("lab", ag, "get_aduser", "dc01_annuaire", HUMAIN, HO)
        assert (r["decision"], r["raison"]) == ("DENY", "mandat_revoque"), ag


def test_8_montee_en_charge(tmp_path):
    # Version courte ; la version complete (10 a 10 000 agents) est dans bench.py
    from generator import NOW, autorites, demandes, generer, oracle
    for n, dp in [(100, 5), (1000, 10), (3000, 20)]:
        p = generer(n, dp, seed=n)
        f = tmp_path / f"p{n}.lp"
        f.write_text(p.vers_lp(), encoding="utf-8")
        m = AiOrbacEngine(f, None)
        lot = demandes(p, 500, seed=dp)
        info = autorites(p, NOW)
        for d, r in zip(lot, m.decide_many(lot, now=NOW)):
            assert (r["decision"] == "PERMIT") == oracle(p, d, NOW, info), d


def test_demo_lab_autorise_puis_refuse(lab):
    """La demonstration demandee : une action autorisee de WIN01 sur DC01, puis une non autorisee."""
    ok = lab.decide("lab", "agent_a", "get_aduser", "dc01_annuaire", HUMAIN, HO)
    ko = lab.decide("lab", "agent_a", "add_adgroupmember", "dc01_groupe_domain_admins", HUMAIN, HO)
    assert ok["decision"] == "PERMIT" and ko["decision"] == "DENY"
    assert ko["raison"] == "non_autorise"
