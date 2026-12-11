"""Console web de demonstration Or-BAC / AI-OrBAC, a lancer sur DC01.

    python console.py            puis ouvrir http://127.0.0.1:8765 dans Edge (sur DC01)

Onglets : Agent (chat LLM + PEP), Decision directe (L1 ou L2 sans LLM), Tests (L1, L2,
PEP), Chronometrage (banc de latence des moteurs + historique de bout en bout), Journal.

Securite : le serveur n'ecoute que sur 127.0.0.1 (jamais sur le reseau), refuse les
requetes dont l'en-tete Host n'est pas local (rebinding DNS) et exige un en-tete
X-Console sur chaque POST (une page web tierce ne peut pas en envoyer).
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import engines
import politique as pol
from agent import FICHIER_CLE, LLM, Agent, lire_cle_fichier
from pep import LOG_MOTEUR_L1, LOG_MOTEUR_L2, LOG_PEP, MODES, PEP, RAISONS

ICI = Path(__file__).resolve().parent
STATIQUE = ICI / "static"
STATIQUES = {"/static/fond.svg": "image/svg+xml"}       # liste blanche des fichiers servis
ORG = engines.ORG

# ---- Scenarios de reference (banc de mesure + verification des decisions) -------
CTX = ["heures_ouvrees"]
SCENARIOS_L2 = [
    ("lecture deleguee (agent_a)", dict(agent="agent_a", action="get_aduser", objet="dc01_annuaire",
                                        source="trusted_human_user", contextes=CTX), "PERMIT", None),
    ("chaine profondeur 3 (agent_c)", dict(agent="agent_c", action="get_aduser", objet="dc01_annuaire",
                                           source="trusted_human_user", contextes=CTX), "PERMIT", None),
    ("escalade (agent_b)", dict(agent="agent_b", action="add_adgroupmember",
                                objet="dc01_groupe_domain_admins", source="trusted_human_user",
                                contextes=CTX), "DENY", "delegant_sans_droit"),
    ("profondeur 4 (agent_d)", dict(agent="agent_d", action="get_aduser", objet="dc01_annuaire",
                                    source="trusted_human_user", contextes=CTX), "DENY",
     "profondeur_depassee"),
    ("source externe", dict(agent="agent_a", action="get_aduser", objet="dc01_annuaire",
                            source="external_source", contextes=CTX), "DENY", "source_non_fiable"),
    ("hors contexte", dict(agent="agent_a", action="get_aduser", objet="dc01_annuaire",
                           source="trusted_human_user", contextes=[]), "DENY", "contexte_faux"),
    ("agent sans mandat", dict(agent="agent_x", action="get_aduser", objet="dc01_annuaire",
                               source="trusted_human_user", contextes=CTX), "DENY", "non_autorise"),
]
SCENARIOS_L1 = [
    ("helpdesk lit l'annuaire", dict(sujet="user_win01", action="get_aduser", objet="dc01_annuaire",
                                     contextes=CTX), "PERMIT", None),
    ("helpdesk reinitialise un mdp", dict(sujet="user_win01", action="set_adaccountpassword",
                                          objet="dc01_comptes", contextes=CTX), "PERMIT", None),
    ("helpdesk modifie Domain Admins", dict(sujet="user_win01", action="add_adgroupmember",
                                            objet="dc01_groupe_domain_admins", contextes=CTX),
     "DENY", "pas_de_permission"),
    ("admin modifie Domain Admins", dict(sujet="admin_dc01", action="add_adgroupmember",
                                         objet="dc01_groupe_domain_admins", contextes=CTX),
     "PERMIT", None),
    ("agent sans role", dict(sujet="agent_a", action="get_aduser", objet="dc01_annuaire",
                             contextes=CTX), "DENY", "sujet_sans_role"),
    ("hors contexte", dict(sujet="user_win01", action="get_aduser", objet="dc01_annuaire",
                           contextes=[]), "DENY", "contexte_faux"),
]

SUITES = {
    "l1": ("Or-BAC", lambda: engines.DIR_L1, ["tests"]),
    "l2": ("AI-OrBAC", lambda: engines.DIR_L2, ["tests"]),
    "pep": ("PEP + agent + console", lambda: ICI, ["test_pep.py"]),
}


def _stats(valeurs: list[float]) -> dict:
    v = sorted(valeurs)
    q = lambda p: v[min(len(v) - 1, int(round(p * (len(v) - 1))))]   # noqa: E731
    lo, hi = v[0], v[-1]
    largeur = (hi - lo) / 20 or 1
    hist = [0] * 20
    for x in v:
        hist[min(19, int((x - lo) / largeur))] += 1
    return {"n": len(v), "min": round(lo, 3), "moyenne": round(statistics.fmean(v), 3),
            "mediane": round(q(0.5), 3), "p95": round(q(0.95), 3), "p99": round(q(0.99), 3),
            "max": round(hi, 3), "ecart_type": round(statistics.pstdev(v), 3),
            "histogramme": {"debut": round(lo, 3), "largeur": round(largeur, 4), "comptes": hist}}


def banc(n: int, politique: Path | None = None) -> dict:
    """Mesure la latence de decision de chaque moteur (sans journal, apres echauffement)."""
    n = max(10, min(int(n), 5000))
    resultats = {}
    politique = Path(politique or engines.POLITIQUE_L2)
    l2 = engines.AiOrbacEngine(politique, None)
    moteurs = [("aiorbac", "AI-OrBAC", SCENARIOS_L2,
                lambda d: l2.decide(ORG, d["agent"], d["action"], d["objet"], d["source"], d["contextes"]))]
    if engines.OrbacEngine:
        l1 = engines.OrbacEngine(engines.politique_orbac_du_lab(politique, ICI / '_genere' / 'orbac_banc.lp'), None)
        moteurs.insert(0, ("orbac", "Or-BAC", SCENARIOS_L1,
                           lambda d: l1.decide(ORG, d["sujet"], d["action"], d["objet"], d["contextes"])))
    for cle, nom, scenarios, juger in moteurs:
        for i in range(10):                                         # echauffement
            juger(scenarios[i % len(scenarios)][1])
        mesures, correctes, par_scenario = [], 0, {s[0]: [] for s in scenarios}
        for i in range(n):
            titre, d, attendu, raison = scenarios[i % len(scenarios)]
            t = time.perf_counter()
            r = juger(d)
            ms = (time.perf_counter() - t) * 1000
            mesures.append(ms)
            par_scenario[titre].append(ms)
            correctes += (r["decision"], r["raison"]) == (attendu, raison)
        resultats[cle] = {"moteur": nom, "decisions": n, "correctes": correctes,
                          **_stats(mesures),
                          "scenarios": [{"titre": s[0], "attendu": s[2] + (f" ({s[3]})" if s[3] else ""),
                                         "moyenne": round(statistics.fmean(par_scenario[s[0]]), 3)}
                                        for s in scenarios]}
    return resultats


def _decrire_tests(dossier: Path, fichier_rel: str) -> dict:
    """Description reelle d'un fichier de tests : docstring du module, et pour chaque test
    sa docstring, ses commentaires et son code (rien n'est invente)."""
    chemin = dossier / fichier_rel
    try:
        source = chemin.read_text(encoding="utf-8")
        arbre = ast.parse(source)
    except (OSError, SyntaxError):
        return {"description": None, "tests": {}}
    lignes = source.splitlines()
    tests = {}
    for n in ast.walk(arbre):
        if isinstance(n, ast.FunctionDef) and n.name.startswith("test"):
            debut = min([d.lineno for d in n.decorator_list] + [n.lineno])
            bloc = lignes[debut - 1:n.end_lineno]
            commentaires = [l.strip()[1:].strip() for l in lignes[n.lineno:n.end_lineno]
                            if l.strip().startswith("#")]
            tests[n.name] = {"docstring": ast.get_docstring(n), "commentaires": commentaires,
                             "code": "\n".join(bloc), "ligne": debut}
    return {"description": ast.get_docstring(arbre), "tests": tests}


def lancer_tests(suite: str) -> dict:
    nom, dossier_f, args = SUITES[suite]
    dossier = Path(dossier_f())
    t = time.perf_counter()
    with tempfile.TemporaryDirectory() as d:
        rapport = Path(d) / "rapport.xml"
        try:
            p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                f"--junitxml={rapport}", "-o", "junit_family=xunit1", *args],
                               cwd=str(dossier), capture_output=True, text=True, timeout=900,
                               encoding="utf-8", errors="replace")
            sortie, code = (p.stdout or "") + (p.stderr or ""), p.returncode
        except Exception as e:
            sortie, code = f"impossible de lancer pytest : {e}", -1
        cas = []
        try:
            for tc in ET.parse(rapport).getroot().iter("testcase"):
                statut, message = "reussi", None
                for tag, st in (("failure", "echec"), ("error", "erreur"), ("skipped", "ignore")):
                    el = tc.find(tag)
                    if el is not None:
                        statut = st
                        message = ((el.get("message") or "") + "\n" + (el.text or "")).strip()[-3000:]
                cas.append({"classe": tc.get("classname", ""), "nom": tc.get("name", ""),
                            "fichier": tc.get("file") or "", "duree_ms": round(float(tc.get("time") or 0) * 1000, 2),
                            "statut": statut, "message": message})
        except (OSError, ET.ParseError):
            pass
    # Regroupement par fichier, avec la description tiree du code des tests.
    fichiers: dict[str, dict] = {}
    for c in cas:
        rel = c["fichier"] or (c["classe"].replace(".", "/") + ".py")
        rel = rel.replace("\\", "/")
        if rel not in fichiers:
            fichiers[rel] = {"fichier": rel, **{k: v for k, v in _decrire_tests(dossier, rel).items()
                                                if k == "description"}, "tests": [],
                             "_desc": _decrire_tests(dossier, rel)["tests"]}
        base, _, params = c["nom"].partition("[")
        info = fichiers[rel]["_desc"].get(base, {})
        fichiers[rel]["tests"].append({**c, "fonction": base, "parametres": params.rstrip("]") or None,
                                       "docstring": info.get("docstring"),
                                       "commentaires": info.get("commentaires", []),
                                       "code": info.get("code"), "ligne": info.get("ligne")})
    for f in fichiers.values():
        f.pop("_desc", None)
        f["reussis"] = sum(x["statut"] == "reussi" for x in f["tests"])
        f["duree_ms"] = round(sum(x["duree_ms"] for x in f["tests"]), 2)
    n_ok = sum(c["statut"] == "reussi" for c in cas)
    return {"suite": suite, "nom": nom, "dossier": str(dossier), "ok": code == 0 and bool(cas),
            "passes": n_ok, "echecs": sum(c["statut"] == "echec" for c in cas),
            "erreurs": sum(c["statut"] == "erreur" for c in cas),
            "ignores": sum(c["statut"] == "ignore" for c in cas), "total": len(cas),
            "duree_s": round(time.perf_counter() - t, 2), "fichiers": list(fichiers.values()),
            "sortie": sortie[-4000:]}


def _dernieres_lignes(chemin: Path, n: int) -> list[dict]:
    try:
        lignes = chemin.read_text(encoding="utf-8").splitlines()[-n:]
    except OSError:
        return []
    out = []
    for l in reversed(lignes):
        try:
            out.append(json.loads(l))
        except json.JSONDecodeError:
            pass
    return out


class Etat:
    def __init__(self, base_url: str, fichier_cle: str, modele: str | None, dry_run: bool,
                 executeur=None, session=None):
        kw = {"executeur": executeur} if executeur else {}
        self.pep = PEP(dry_run=dry_run, session=session, **kw)
        self.base_url, self.fichier_cle, self.modele = base_url, fichier_cle, modele
        self.verrou = threading.Lock()
        self.historique: list[dict] = []
        self.agent = Agent(None, self.pep)
        self.erreur_llm = None
        self.connecter_llm()

    def connecter_llm(self):
        cle = os.environ.get("LLAMA_API_KEY") or lire_cle_fichier(self.fichier_cle, bavard=False)
        if not cle:
            self.agent.llm, self.erreur_llm = None, f"cle API introuvable ({self.fichier_cle})"
            return
        try:
            self.agent.llm, self.erreur_llm = LLM(self.base_url, cle, self.modele), None
        except Exception as e:
            self.agent.llm, self.erreur_llm = None, str(e)

    def config(self) -> dict:
        p = self.pep
        return {"mode": p.mode, "agent": p.agent, "sujet": p.sujet, "source": p.source,
                "contextes": p.contextes, "dry_run": p.dry_run}

    def valeurs(self) -> dict:
        return engines.valeurs_politique(self.pep.politique_chemin)

    def etat_politique(self) -> dict:
        m = self.pep.magasin
        return {"mode": m.mode, "raison": m.raison, "chemin": str(self.pep.politique_chemin),
                "modifiable": m.modifiable(), "sha": self.pep.politique_sha,
                "version_moteur": self.pep.l2.version}

    def session(self) -> dict:
        p, v = self.pep, self.valeurs()
        return {"compte": p.session, "machine": p.machine, "sujet": p.sujet,
                "role": v["roles"].get(p.sujet), "reconnu": p.sujet in v["roles"],
                "agents_mandates": sorted({m["agent"] for m in v["mandats"] if m["principal"] == p.sujet})}

    def appliquer(self, c: dict):
        p, ident = self.pep, re.compile(r"[a-z][a-z0-9_]{0,63}")
        if c.get("mode") in MODES:
            p.mode = c["mode"]
        for k in ("agent", "source"):                 # l'humain vient de la session Windows
            if isinstance(c.get(k), str) and ident.fullmatch(c[k]):
                setattr(p, k, c[k])
        if isinstance(c.get("contextes"), list):
            p.contextes = [x for x in c["contextes"] if isinstance(x, str) and ident.fullmatch(x)]
        if isinstance(c.get("dry_run"), bool):
            p.dry_run = c["dry_run"]

    def resume(self) -> dict:
        return {"llm": {"ok": self.agent.llm is not None, "url": self.base_url,
                        "modele": self.agent.llm.modele if self.agent.llm else None,
                        "erreur": self.erreur_llm},
                "moteurs": {"aiorbac": {"ok": True, "version": self.pep.l2.version,
                                        "dossier": str(engines.DIR_L2)},
                            "orbac": {"ok": self.pep.l1 is not None,
                                      "version": self.pep.l1.version if self.pep.l1 else None,
                                      "dossier": str(engines.DIR_L1), "erreur": engines.ERREUR_L1}},
                "session": self.session(), "politique": self.etat_politique(),
                "config": self.config(), "valeurs": self.valeurs(), "raisons": RAISONS,
                "scenarios": {"orbac": [{"titre": t, **d, "attendu": a, "raison": r} for t, d, a, r in SCENARIOS_L1],
                              "aiorbac": [{"titre": t, **d, "attendu": a, "raison": r} for t, d, a, r in SCENARIOS_L2]}}


def fabriquer_handler(etat: Etat, port: int):
    hotes = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, code: int, corps):
            b = json.dumps(corps, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def _hote_ok(self) -> bool:
            if self.headers.get("Host") not in hotes:
                self._json(403, {"erreur": "hote refuse"})
                return False
            return True

        def do_GET(self):
            if not self._hote_ok():
                return
            try:
                self._get()
            except Exception as e:                                       # noqa: BLE001
                print(f"[console] erreur sur {self.path} : {e.__class__.__name__}: {e}", flush=True)
                self._json(500, {"erreur": f"{e.__class__.__name__}: {e}"})

        def _get(self):
            if self.path in ("/", "/index.html"):
                b = (STATIQUE / "index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(b)
            elif self.path in STATIQUES:
                b = (STATIQUE / self.path.rsplit("/", 1)[1]).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", STATIQUES[self.path])
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Cache-Control", "max-age=3600")
                self.end_headers()
                self.wfile.write(b)
            elif self.path == "/api/etat":
                with etat.verrou:
                    etat.pep.rafraichir_politique()
                    self._json(200, etat.resume())
            elif self.path == "/api/politique":
                # Pas d'attente derriere une requete de l'agent (le LLM peut prendre une minute) :
                # si le verrou est pris, on lit la politique active sans recharger les moteurs.
                if etat.verrou.acquire(timeout=2):
                    try:
                        etat.pep.rafraichir_politique()
                    finally:
                        etat.verrou.release()
                texte = etat.pep.magasin.lire()
                self._json(200, {**etat.etat_politique(), "texte": texte,
                                 "graphe": pol.graphe(texte),
                                 "historique": etat.pep.magasin.historique()})
            elif self.path == "/api/journal":
                self._json(200, {"pep": _dernieres_lignes(LOG_PEP, 40),
                                 "aiorbac": _dernieres_lignes(LOG_MOTEUR_L2, 40),
                                 "orbac": _dernieres_lignes(LOG_MOTEUR_L1, 40)})
            elif self.path == "/api/historique":
                self._json(200, etat.historique[-50:])
            else:
                self._json(404, {"erreur": "inconnu"})

        def do_POST(self):
            if not self._hote_ok():
                return
            if self.headers.get("X-Console") != "1":
                return self._json(403, {"erreur": "en-tete X-Console manquant"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                corps = json.loads(self.rfile.read(n) or b"{}") if n else {}
                if not isinstance(corps, dict):
                    raise ValueError("corps JSON attendu")
                self._json(200, self._router(corps))
            except Exception as e:
                self._json(500, {"erreur": str(e), "trace": traceback.format_exc()[-1500:]})

        def _router(self, c: dict):
            chemin = self.path
            if chemin == "/api/config":
                with etat.verrou:
                    etat.appliquer(c)
                return etat.config()
            if chemin == "/api/reset":
                with etat.verrou:
                    etat.agent.reset()
                return {"ok": True}
            if chemin == "/api/llm/reconnecter":
                with etat.verrou:
                    etat.connecter_llm()
                return etat.resume()["llm"]
            if chemin == "/api/chat":
                texte = str(c.get("message", "")).strip()[:4000]
                if not texte:
                    raise ValueError("message vide")
                with etat.verrou:
                    r = etat.agent.demander(texte)
                    r["config"] = etat.config()
                etat.historique.append({"heure": time.strftime("%H:%M:%S"), "demande": texte,
                                        "mode": r["config"]["mode"], "chrono": r["chrono"],
                                        "appels_llm": r["appels_llm"],
                                        "decisions": [f"{e['outil']}:{e['decision']}" for e in r["etapes"]]})
                return r
            if chemin == "/api/decision":
                with etat.verrou:
                    etat.pep.rafraichir_politique()
                return self._decision(c)
            if chemin == "/api/politique/verifier":
                texte = str(c.get("texte", ""))[:200000]
                v = pol.valider(texte)
                actuel = etat.pep.politique_chemin.read_text(encoding="utf-8")
                return {"validation": v, "impact": pol.impact(actuel, texte) if v["ok"] else None,
                        "graphe": pol.graphe(texte) if v["ok"] else None}
            if chemin == "/api/politique/enregistrer":
                texte = str(c.get("texte", ""))[:200000]
                v = pol.valider(texte)
                if not v["ok"]:
                    return {"enregistre": False, "validation": v}
                with etat.verrou:
                    entree = etat.pep.magasin.enregistrer(texte, etat.pep.session,
                                                          str(c.get("commentaire", ""))[:300])
                    etat.pep.rafraichir_politique()
                return {"enregistre": True, "entree": entree, "politique": etat.etat_politique()}
            if chemin == "/api/politique/restaurer":
                with etat.verrou:
                    entree = etat.pep.magasin.restaurer(str(c.get("nom", "")), etat.pep.session)
                    etat.pep.rafraichir_politique()
                return {"enregistre": True, "entree": entree, "politique": etat.etat_politique()}
            if chemin == "/api/tests":
                suite = c.get("suite")
                if suite not in SUITES:
                    raise ValueError("suite inconnue")
                return lancer_tests(suite)
            if chemin == "/api/banc":
                return banc(int(c.get("n", 300)), etat.pep.politique_chemin)
            raise ValueError(f"route inconnue : {chemin}")

        def _decision(self, c: dict):
            moteur = c.get("moteur")
            ctx = c.get("contextes") if isinstance(c.get("contextes"), list) else []
            t = time.perf_counter()
            if moteur == "aiorbac":
                d = etat.pep.l2.decide(ORG, c.get("demandeur"), c.get("action"), c.get("objet"),
                                       c.get("source"), ctx)
            elif moteur == "orbac" and etat.pep.l1:
                d = etat.pep.l1.decide(ORG, c.get("demandeur"), c.get("action"), c.get("objet"), ctx)
            else:
                raise ValueError("moteur inconnu ou indisponible")
            d["mesure_ms"] = round((time.perf_counter() - t) * 1000, 3)
            d["explication"] = RAISONS.get(d.get("raison"), d.get("raison"))
            return d

    return Handler


def main():
    p = argparse.ArgumentParser(description="Console web Or-BAC / AI-OrBAC")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--base-url", default="http://10.10.10.20:8080/v1")
    p.add_argument("--modele")
    p.add_argument("--fichier-cle", default=str(FICHIER_CLE))
    p.add_argument("--dry-run", action="store_true", help="demarrer sans executer les commandes AD")
    a = p.parse_args()
    etat = Etat(a.base_url, a.fichier_cle, a.modele, a.dry_run)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), fabriquer_handler(etat, a.port))
    s = etat.session()
    print(f"Session : {s['compte']} sur {s['machine']} -> sujet {s['sujet']} (role {s['role'] or 'aucun'})")
    print(f"Console : http://127.0.0.1:{a.port}   (Ctrl+C pour arreter)")
    print(f"LLM : {etat.agent.llm.modele if etat.agent.llm else 'indisponible - ' + str(etat.erreur_llm)}")
    print(f"Or-BAC : {'ok' if etat.pep.l1 else engines.ERREUR_L1}")
    print(f"Politique : {etat.pep.magasin.raison}"
          f"{' (modifiable)' if etat.pep.magasin.modifiable() else ' (lecture seule)'}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
