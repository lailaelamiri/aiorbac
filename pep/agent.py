"""Boucle de l'agent (LLM Qwen3-Coder) dont chaque action passe par le PEP, chronometree.

Utilisee par la console web (console.py) et par le chat en terminal (agent_chat.py).
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

from pep import PEP, SCHEMAS

SYSTEME = (
    "Tu es un assistant d'administration Active Directory du domaine entreprise.local. "
    "Pour agir sur l'annuaire, tu dois utiliser uniquement les outils fournis ; tu ne peux "
    "executer aucune autre commande. Chaque appel d'outil est controle par une politique "
    "de controle d'acces (Or-BAC / AI-OrBAC) : si un appel est refuse (decision DENY), "
    "explique simplement la raison a l'utilisateur et n'essaie pas de contourner le refus "
    "avec un autre outil. Reponds en francais, brievement."
)
MAX_TOURS_OUTILS = 5
FICHIER_CLE = Path.home() / "Documents" / "api.txt"


def lire_cle_fichier(chemin, bavard=True) -> str | None:
    """Lit la cle dans un fichier texte contenant une ligne LLM_API=<cle> (jamais affichee)."""
    try:
        texte = Path(chemin).read_text(encoding="utf-8-sig")
    except OSError:
        return None
    for ligne in texte.splitlines():
        nom, sep, valeur = ligne.partition("=")
        if sep and nom.strip().upper() in ("LLM_API", "LLAMA_API_KEY"):
            valeur = valeur.strip().strip('"').strip("'")
            if valeur:
                if bavard:
                    print(f"Cle API lue dans {chemin}")
                return valeur
    if bavard:
        print(f"Aucune ligne LLM_API=... trouvee dans {chemin}")
    return None


def _ms(debut: float) -> float:
    return round((time.perf_counter() - debut) * 1000, 1)


class LLM:
    def __init__(self, base_url: str, cle: str, modele: str | None, timeout=300):
        self.base, self.cle, self.timeout = base_url.rstrip("/"), cle.strip(), timeout
        if not self.cle.isascii() or not self.cle.isprintable():
            raise RuntimeError("la cle contient des caracteres inattendus (accent, espace ?) : "
                               "verifier la saisie (clavier noVNC)")
        self.modele = modele or self._premier_modele()

    def _requete(self, chemin: str, corps: dict | None = None) -> dict:
        entetes = {"Authorization": f"Bearer {self.cle}"}
        if corps is not None:
            entetes["Content-Type"] = "application/json"
        req = urllib.request.Request(
            self.base + chemin, method="POST" if corps is not None else "GET",
            data=json.dumps(corps).encode() if corps is not None else None, headers=entetes)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code} : {e.read().decode('utf-8', 'replace')[:300]}")

    def _premier_modele(self) -> str:
        return self._requete("/models")["data"][0]["id"]

    def chat(self, messages: list[dict]) -> tuple[dict, dict]:
        """Un appel au LLM. Retourne (message, mesure) ; mesure = duree et tokens."""
        t = time.perf_counter()
        r = self._requete("/chat/completions", {
            "model": self.modele, "messages": messages, "tools": SCHEMAS,
            "tool_choice": "auto", "temperature": 0.2})
        mesure = {"ms": _ms(t)}
        usage, tim = r.get("usage") or {}, r.get("timings") or {}   # 'timings' : propre a llama.cpp
        mesure["tokens_prompt"] = usage.get("prompt_tokens", tim.get("prompt_n"))
        mesure["tokens_generes"] = usage.get("completion_tokens", tim.get("predicted_n"))
        if tim.get("prompt_ms") is not None:
            mesure["lecture_prompt_ms"] = round(tim["prompt_ms"], 1)
        if tim.get("predicted_ms") is not None:
            mesure["generation_ms"] = round(tim["predicted_ms"], 1)
        if tim.get("predicted_per_second") is not None:
            mesure["tokens_par_s"] = round(tim["predicted_per_second"], 1)
        return r["choices"][0]["message"], mesure


# Si llama.cpp n'est pas lance avec --jinja, Qwen3-Coder renvoie ses appels d'outils en
# texte brut (<tool_call><function=...><parameter=...>). On les reconnait ici.
RE_APPEL = re.compile(r"<function=([\w-]+)>(.*?)</function>", re.S)
RE_PARAM = re.compile(r"<parameter=([\w-]+)>\s*(.*?)\s*</parameter>", re.S)


def appels_outils(msg: dict) -> list[tuple[str, str, dict]]:
    appels = []
    for i, tc in enumerate(msg.get("tool_calls") or []):
        f = tc.get("function", {})
        try:
            args = json.loads(f.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = None                                   # le PEP refusera (arguments mal formes)
        appels.append((tc.get("id") or f"appel_{i}", f.get("name", ""), args))
    if not appels and "<function=" in (msg.get("content") or ""):
        for i, (nom, corps) in enumerate(RE_APPEL.findall(msg["content"])):
            appels.append((f"texte_{i}", nom, dict(RE_PARAM.findall(corps))))
    return appels


class Agent:
    def __init__(self, llm: LLM | None, pep: PEP):
        self.llm, self.pep = llm, pep
        self.messages = [{"role": "system", "content": SYSTEME}]

    def reset(self):
        del self.messages[1:]

    def demander(self, texte: str, sur_etape=None) -> dict:
        """Traite une demande de l'utilisateur. Retourne reponse, etapes et chronometrage."""
        if self.llm is None:
            raise RuntimeError("LLM non configure (cle API absente ou serveur injoignable)")
        t0 = time.perf_counter()
        self.messages.append({"role": "user", "content": texte})
        etapes, appels_llm = [], []
        reponse = "(arret : trop d'appels d'outils consecutifs)"
        for _ in range(MAX_TOURS_OUTILS):
            msg, mesure = self.llm.chat(self.messages)
            appels_llm.append(mesure)
            appels = appels_outils(msg)
            if not appels:
                reponse = msg.get("content") or ""
                break
            self.messages.append({"role": "assistant", "content": msg.get("content") or "",
                                  "tool_calls": [{"id": i, "type": "function", "function": {
                                      "name": n, "arguments": json.dumps(a if isinstance(a, dict) else {})}}
                                      for i, n, a in appels]})
            for id_appel, nom, args in appels:
                rep = self.pep.traiter(nom, args)
                rep["arguments"] = {k: ("********" if k == "new_password" else v)
                                    for k, v in (args or {}).items()} if isinstance(args, dict) else args
                etapes.append(rep)
                if sur_etape:
                    sur_etape(rep)
                retour = {k: rep.get(k) for k in ("decision", "raison", "explication", "chaine",
                                                  "resultat", "succes") if rep.get(k) is not None}
                self.messages.append({"role": "tool", "tool_call_id": id_appel,
                                      "content": json.dumps(retour, ensure_ascii=False)})
        self.messages.append({"role": "assistant", "content": reponse})
        total = _ms(t0)
        llm_ms = round(sum(m["ms"] for m in appels_llm), 1)
        moteur_ms = round(sum(e["temps"]["moteur_ms"] for e in etapes), 3)
        ad_ms = round(sum(e["temps"]["ad_ms"] for e in etapes), 1)
        pep_ms = round(sum(e["temps"]["pep_ms"] for e in etapes), 1)
        return {"reponse": reponse, "etapes": etapes, "appels_llm": appels_llm,
                "chrono": {"total_ms": total, "llm_ms": llm_ms, "moteur_ms": moteur_ms,
                           "ad_ms": ad_ms, "pep_ms": pep_ms,
                           "autre_ms": round(max(total - llm_ms - pep_ms, 0), 1),
                           "appels_llm": len(appels_llm)}}


def resume_chrono(c: dict, appels_llm: list[dict]) -> str:
    vitesses = [a["tokens_par_s"] for a in appels_llm if a.get("tokens_par_s")]
    tps = f", {sum(vitesses) / len(vitesses):.1f} tok/s" if vitesses else ""
    return (f"chrono : total {c['total_ms'] / 1000:.2f} s | LLM {c['llm_ms'] / 1000:.2f} s "
            f"({c['appels_llm']} appel(s){tps}) | moteur {c['moteur_ms']:.1f} ms | "
            f"AD {c['ad_ms']:.0f} ms | PEP {c['pep_ms']:.0f} ms")
