#!/usr/bin/env python3
"""Test de charge de RBER Connect — Portail captif RBER (v1.0, 14/12/2026).

Question : RBER Connect (Keycloak) supporte-t-il l'arrivee des etudiants
sur le portail WiFi ? Besoin de l'UAC : 4 000 appareils, soit jusqu'a
200 authentifications par minute (3,3 par seconde) en pointe.

Le script rejoue ce que fait le navigateur d'un etudiant : il ouvre la page
de connexion de RBER Connect pour le portail, envoie l'identifiant et le
mot de passe, et verifie que RBER Connect accepte. Il s'arrete la : il ne
touche ni au portail ni au pare-feu, et n'ouvre aucun acces WiFi.

Il monte par paliers (1, 3, 6 puis 10 connexions par seconde, une minute
chacun) et s'arrete de lui-meme si RBER Connect faiblit.

A SAVOIR AVANT DE LANCER
  - RBER Connect sert d'autres applications : lancer hors heure de pointe.
  - Utiliser un compte DE TEST dedie, pas un compte reel.
  - Le script verifie d'abord le mot de passe par UNE connexion. S'il est
    faux, il s'arrete : aucun risque de verrouiller le compte.
  - Chaque connexion reussie cree une session dans RBER Connect pour ce
    compte (environ 1 200 pour le test complet). Elles expirent seules.

  python test_charge_rberconnect.py --utilisateur <compte de test>

Prerequis : Python 3, aucun module a installer.
"""
import argparse
import base64
import getpass
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import statistics
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None                      # on veut VOIR la redirection, pas la suivre


FORM = re.compile(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', re.S)
FORM_ALT = re.compile(r'<form[^>]*action="([^"]+)"[^>]*id="kc-form-login"', re.S)


def one_login(cfg, password):
    """Une authentification complete. Retourne (ok, t_page, t_auth, detail)."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), NoRedirect())
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode({
        "response_type": "code", "client_id": cfg.client,
        "redirect_uri": cfg.redirect, "scope": "openid",
        "state": secrets.token_urlsafe(8),
        "code_challenge": challenge, "code_challenge_method": "S256"})
    url = f"{cfg.url}/realms/{cfg.realm}/protocol/openid-connect/auth?{q}"
    t0 = time.perf_counter()
    try:
        with opener.open(url, timeout=cfg.timeout) as r:
            page = r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return False, time.perf_counter() - t0, 0.0, f"page de connexion : HTTP {e.code}"
    except Exception as e:
        return False, time.perf_counter() - t0, 0.0, f"page de connexion : {type(e).__name__}"
    t_page = time.perf_counter() - t0
    m = FORM.search(page) or FORM_ALT.search(page)
    if not m:
        return False, t_page, 0.0, "formulaire de connexion introuvable dans la page"
    action = html.unescape(m.group(1))
    data = urllib.parse.urlencode({"username": cfg.utilisateur, "password": password,
                                   "credentialId": ""}).encode()
    t1 = time.perf_counter()
    try:
        with opener.open(urllib.request.Request(action, data=data), timeout=cfg.timeout) as r:
            body = r.read().decode(errors="replace")
        t_auth = time.perf_counter() - t1
        # 200 = RBER Connect reaffiche le formulaire : identifiants refuses
        why = "identifiants refuses" if "kc-form-login" in body else "reponse inattendue (HTTP 200)"
        return False, t_page, t_auth, why
    except urllib.error.HTTPError as e:
        t_auth = time.perf_counter() - t1
        loc = e.headers.get("Location", "")
        if e.code in (302, 303) and loc.startswith(cfg.redirect) and "code=" in loc:
            return True, t_page, t_auth, ""
        if e.code in (302, 303):
            return False, t_page, t_auth, f"redirection inattendue vers {loc[:80]}"
        return False, t_page, t_auth, f"authentification : HTTP {e.code}"
    except Exception as e:
        return False, t_page, time.perf_counter() - t1, f"authentification : {type(e).__name__}"


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    return round(s[min(len(s) - 1, int(len(s) * p / 100))], 2)


def run_step(cfg, password, rate, duration):
    total = int(rate * duration)
    results, lock = [], threading.Lock()
    abort = threading.Event()

    def task():
        if abort.is_set():
            return
        r = one_login(cfg, password)
        with lock:
            results.append(r)
            done = len(results)
            bad = sum(1 for x in results if not x[0])
            # arret rapide : 10 echecs sur les 10 premieres, ou identifiants refuses
            if (done >= 10 and bad == done) or "identifiants refuses" in r[3]:
                abort.set()

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(400, max(20, int(rate * cfg.timeout)))) as pool:
        for i in range(total):
            if abort.is_set():
                break
            pool.submit(task)
            wait = t0 + (i + 1) / rate - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
    elapsed = time.perf_counter() - t0
    ok = [r for r in results if r[0]]
    totals = [r[1] + r[2] for r in ok]
    errors = {}
    for r in results:
        if not r[0]:
            errors[r[3]] = errors.get(r[3], 0) + 1
    n = len(results)
    return {
        "demande_par_seconde": rate, "lancees": n, "reussies": len(ok),
        "erreurs_pct": round(100 * (n - len(ok)) / n, 1) if n else 100.0,
        "obtenu_par_minute": round(len(ok) / elapsed * 60) if elapsed else 0,
        "temps_median_s": round(statistics.median(totals), 2) if totals else None,
        "temps_p95_s": pct(totals, 95), "temps_max_s": round(max(totals), 2) if totals else None,
        "page_mediane_s": round(statistics.median([r[1] for r in ok]), 2) if ok else None,
        "authentification_mediane_s": round(statistics.median([r[2] for r in ok]), 2) if ok else None,
        "erreurs": errors, "interrompu": abort.is_set(),
    }


def main():
    p = argparse.ArgumentParser(description="Test de charge de RBER Connect")
    p.add_argument("--utilisateur", required=True, help="compte DE TEST")
    p.add_argument("--url", default="https://auth.rber.bj")
    p.add_argument("--realm", default="RBERConnect")
    p.add_argument("--client", default="captive-portal")
    p.add_argument("--redirect", default="https://portal.rber.bj/callback")
    p.add_argument("--paliers", default="1,3,6,10", help="connexions par seconde")
    p.add_argument("--duree", type=int, default=60, help="secondes par palier")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--erreurs-max", type=float, default=20.0, help="%% d'erreurs qui arrete le test")
    p.add_argument("--p95-max", type=float, default=10.0, help="secondes qui arretent le test")
    cfg = p.parse_args()
    cfg.url = cfg.url.rstrip("/")

    password = os.environ.get("RBER_TEST_PASSWORD") or getpass.getpass(
        f"Mot de passe de {cfg.utilisateur} (non affiche, non enregistre) : ")

    print("Verification du compte par une seule connexion ... ", end="", flush=True)
    ok, t_page, t_auth, why = one_login(cfg, password)
    if not ok:
        sys.exit(f"ECHEC ({why}). Test non lance : corriger le compte ou le mot de passe.")
    print(f"OK (page {t_page:.2f} s, authentification {t_auth:.2f} s)")

    steps, stop = [], None
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    for rate in [float(x) for x in cfg.paliers.split(",")]:
        print(f"\nPalier {rate:g} connexion(s) par seconde pendant {cfg.duree} s ...", flush=True)
        s = run_step(cfg, password, rate, cfg.duree)
        steps.append(s)
        print(f"  {s['reussies']}/{s['lancees']} reussies, {s['erreurs_pct']} % d'erreurs, "
              f"mediane {s['temps_median_s']} s, 95 % sous {s['temps_p95_s']} s, "
              f"debit obtenu {s['obtenu_par_minute']}/minute", flush=True)
        if s["erreurs"]:
            print(f"  erreurs : {json.dumps(s['erreurs'], ensure_ascii=False)}")
        if s["interrompu"] or s["erreurs_pct"] > cfg.erreurs_max:
            stop = f"trop d'erreurs au palier {rate:g}/s"
        elif s["temps_p95_s"] is not None and s["temps_p95_s"] > cfg.p95_max:
            stop = f"reponses trop lentes au palier {rate:g}/s"
        if stop:
            print(f"\nARRET : {stop}. Les paliers suivants ne sont pas lances.")
            break
        time.sleep(10)                     # laisser RBER Connect souffler entre deux paliers

    good = [s for s in steps if s["erreurs_pct"] <= 1 and (s["temps_p95_s"] or 99) <= 5]
    best = max((s["obtenu_par_minute"] for s in good), default=0)
    print("\n=== RESULTATS (a renvoyer tels quels) ===")
    print(json.dumps({"debut": started, "cible": cfg.url, "client": cfg.client,
                      "arret": stop, "paliers": steps,
                      "debit_tenu_sans_erreur_par_minute": best,
                      "besoin_uac_par_minute": 200}, indent=2, ensure_ascii=False))
    print(f"\nLecture : debit tenu avec moins de 1 % d'erreurs et 95 % des reponses sous 5 s : "
          f"{best} par minute. Besoin de l'UAC en pointe : 200 par minute.")


if __name__ == "__main__":
    main()
