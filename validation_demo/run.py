"""Isolated experimental runner; never edits the delivered engines or lab policy."""
import argparse
import csv
import json
import platform
import sys
import tempfile
import time
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bench
from generator import generer, demandes, autorites, oracle, NOW

def save(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

def validation(out, quick):
    rows = []
    totals = Counter()
    # 5 agent counts x 20 depth limits x 1000 = 100000 requests.
    agents = [10, 100, 1000, 5000, 10000] if not quick else [10]
    depths = range(1, 21) if not quick else [1, 5]
    n = 1000 if not quick else 20
    with (out / "requests.jsonl").open("w", encoding="utf-8") as log:
        for na in agents:
            for dp in depths:
                seed = na * 100 + dp
                p = generer(na, dp, seed=seed)
                lot = demandes(p, n, seed=seed+1)
                info = autorites(p, NOW)
                fields = ("requests", "correct", "false_permit", "false_deny", "permits",
                          "containment_violations", "escalation_cases", "escalation_violations",
                          "untrusted_cases", "untrusted_violations", "revoked_reason", "engine_errors")
                counts = Counter({field: 0 for field in fields})
                start = time.perf_counter()
                with tempfile.TemporaryDirectory() as t:
                    m = bench._moteur(p, Path(t))
                    results = m.decide_many(lot, now=NOW)
                assert len(results) == len(lot)
                for d, r in zip(lot, results):
                    expected = oracle(p, d, NOW, info)
                    permit = r["decision"] == "PERMIT"
                    counts["requests"] += 1
                    counts["correct"] += expected == permit
                    counts["false_permit"] += permit and not expected
                    counts["false_deny"] += expected and not permit
                    counts["permits"] += permit
                    counts["containment_violations"] += permit and not bench.confinement_ok(p,d,r["chaine"],info)
                    for cat, match in [("escalation", d["categorie"]=="escalade"),
                                       ("untrusted", d["source"] not in p.trusted)]:
                        counts[cat+"_cases"] += match
                        counts[cat+"_violations"] += match and permit
                    counts["revoked_reason"] += r["raison"] == "mandat_revoque"
                    counts["engine_errors"] += r["raison"] in {"erreur_moteur","modele_ambigu","politique_incoherente","politique_invalide"}
                    log.write(json.dumps({"agents":na,"depth":dp,"seed":seed,"request":d,"expected_permit":expected,"result":r})+"\n")
                totals.update(counts)
                rows.append({"agents":na,"depth":dp,"seed":seed,**counts,"seconds":round(time.perf_counter()-start,3)})
                save(out / "validation.csv",rows)
                print(rows[-1],flush=True)
    (out / "summary.json").write_text(json.dumps(dict(totals),indent=2),encoding="utf-8")
    print(dict(totals))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["quick","validation","latency"])
    args=parser.parse_args()
    out=ROOT/"validation_demo"/"resultats"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out.mkdir(parents=True)
    import clingo
    (out/"environment.json").write_text(json.dumps({"platform":platform.platform(),"python":sys.version,"clingo":clingo.__version__,"processor":platform.processor(),"mode":args.mode},indent=2),encoding="utf-8")
    if args.mode=="latency":
        for name,fn in [("depth",bench.latence_profondeur),("size",bench.latence_taille),("agents",bench.latence_agents),("rules",bench.latence_regles)]:
            save(out/(name+".csv"),fn())
    else:
        validation(out,args.mode=="quick")
    print("Results:",out)
if __name__=="__main__":
    main()
