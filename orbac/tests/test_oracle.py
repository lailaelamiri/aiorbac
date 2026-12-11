"""Le moteur Clingo et l'oracle Python independant donnent toujours la meme decision,
et chaque refus a exactement une raison."""
from engine import OrbacEngine
from generator import demandes, generer, oracle


def test_accord_moteur_oracle(tmp_path):
    total = 0
    for seed in range(4):
        p = generer(80, seed)
        f = tmp_path / f"p{seed}.lp"
        f.write_text(p.vers_lp(), encoding="utf-8")
        m = OrbacEngine(f, None)
        lot = demandes(p, 300, seed)
        for d, r in zip(lot, m.decide_many(lot)):
            assert (r["decision"] == "PERMIT") == oracle(p, d), d
            assert (r["raison"] is None) == (r["decision"] == "PERMIT")
            total += 1
    assert total == 1200
