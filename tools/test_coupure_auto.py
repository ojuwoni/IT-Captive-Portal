#!/usr/bin/env python3
"""Test automatique de la coupure des connexions — Portail captif RBER (v1.0, 10/12/2026).

A lancer depuis UN SEUL ordinateur, connecte au WiFi de test et deja
authentifie sur le portail (Internet doit fonctionner). Personne d'autre
n'a rien a faire : le script ouvre lui-meme une connexion longue vers
Internet, envoie l'ordre de coupure au pfSense, et constate si SA
connexion a ete coupee, a la seconde pres.

Il essaie plusieurs formes d'ordre, l'une apres l'autre, et affiche un
tableau. L'ordinateur reste autorise : apres chaque coupure, Internet
revient tout seul.

Prerequis : Python 3 (aucun module a installer) ; le mot de passe du
compte portal-api-user ; l'acces a l'API Nexus du pfSense depuis ce poste.

  python test_coupure_auto.py --url https://10.24.112.34:18443

Ce que le script NE verifie PAS : qu'un autre appareil n'est pas touche.
"""
import argparse
import base64
import getpass
import http.client
import ipaddress
import json
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def b64(t):
    return base64.b64encode(t.encode()).decode()


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    finally:
        s.close()


class Api:
    def __init__(self, base):
        self.base, self.token = base.rstrip("/"), None
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE      # certificat auto-signe du pfSense

    def call(self, method, path, body=None, timeout=15):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"texte": raw[:200].decode(errors="replace")}


class Probe:
    """Une connexion longue vers Internet, sollicitee chaque seconde."""

    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        self.https, self.host = u.scheme == "https", u.hostname
        self.port = u.port or (443 if self.https else 80)
        self.path = u.path or "/"
        self.conn = None

    def open(self):
        cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
        self.conn = cls(self.host, self.port, timeout=5)
        self.exchange()

    def exchange(self):
        """Un aller-retour sur la MEME connexion. Leve une erreur si elle est coupee."""
        self.conn.request("GET", self.path, headers={"Connection": "keep-alive"})
        r = self.conn.getresponse()
        r.read()
        if r.will_close:
            raise ConnectionError("le serveur a ferme la connexion de lui-meme")

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass


def run_case(name, probe_url, kill, watch):
    """Retourne (verdict, detail). kill=None : temoin sans ordre."""
    p = Probe(probe_url)
    try:
        p.open()
        for _ in range(3):
            time.sleep(1)
            p.exchange()
    except Exception as exc:
        return "INDETERMINE", f"connexion de test impossible avant l'ordre : {exc}"

    answer = {"txt": "aucun ordre (temoin)"}
    if kill:
        def send():
            try:
                st, r = kill()
                answer["txt"] = f"HTTP {st} {json.dumps(r)[:80]}"
            except Exception as exc:   # normal si l'ordre a coupe aussi la connexion du script
                answer["txt"] = f"sans reponse ({type(exc).__name__})"
        th = threading.Thread(target=send, daemon=True)
        t0 = time.time()
        th.start()
    else:
        t0 = time.time()

    verdict, detail = "PAS COUPEE", f"encore vivante apres {watch} s"
    while time.time() - t0 < watch:
        time.sleep(1)
        try:
            p.exchange()
        except Exception as exc:
            verdict = "COUPEE"
            detail = f"apres {time.time() - t0:.0f} s ({type(exc).__name__})"
            break
    if kill:
        th.join(timeout=20)
    p.close()
    return verdict, f"{detail} — reponse du pfSense : {answer['txt']}"


def main():
    a = argparse.ArgumentParser(description="Test automatique de la coupure")
    a.add_argument("--url", required=True, help="API Nexus, ex. https://10.24.112.34:18443")
    a.add_argument("--utilisateur", default="portal-api-user")
    a.add_argument("--ip", help="adresse de ce poste (detectee par defaut)")
    a.add_argument("--equipement", default="localhost")
    a.add_argument("--sonde", default="https://www.google.com/generate_204",
                   help="adresse Internet utilisee pour la connexion longue")
    a.add_argument("--duree", type=int, default=20, help="secondes d'observation")
    args = a.parse_args()

    ip = str(ipaddress.ip_address(args.ip or local_ip()))
    print(f"Adresse de ce poste : {ip}")
    print("Verifier que c'est bien l'adresse du WiFi de test (10.24.127.x). "
          "Sinon : Ctrl+C et relancer avec --ip.\n")

    api = Api(args.url)
    pw = getpass.getpass(f"Mot de passe de {args.utilisateur} (non affiche, non enregistre) : ")
    try:
        st, r = api.call("POST", "/api/login",
                         {"username": b64(args.utilisateur), "password": b64(pw)})
    except Exception as exc:
        sys.exit(f"API Nexus injoignable depuis ce poste ({exc}). "
                 "Demander a Harris d'autoriser ce poste vers le port de l'API.")
    if st != 200 or not r.get("token"):
        sys.exit(f"Connexion a l'API refusee : HTTP {st} {json.dumps(r)[:200]}")
    api.token = r["token"]
    root = f"/api/device/pfsense/{args.equipement}/api/diag/states?"

    def order(**params):
        return lambda: api.call("DELETE", root + urllib.parse.urlencode(params))

    last = int(ip.rsplit(".", 1)[1])
    cases = [
        ("0. Temoin, sans ordre", None),
        ("1. Source + destination", order(srcip=ip, dstip="0.0.0.0/0")),
        ("2. Filtre avec « : » (exact)", order(filter_str=f"{ip}:")),
    ]
    if not 1 <= last <= 25:
        cases.append(("3. Filtre simple (forme actuelle du portail)", order(filter_str=ip)))
    else:
        print("Forme 3 (filtre simple) non essayee : cette adresse est le debut "
              "d'autres adresses, l'ordre pourrait toucher des voisins.\n")

    results = []
    for name, kill in cases:
        print(f"{name} ... ", end="", flush=True)
        verdict, detail = run_case(name, args.sonde, kill, args.duree)
        print(verdict)
        results.append((name, verdict, detail))
        time.sleep(3)                 # laisser le poste rouvrir ses connexions

    print("\n=== RESULTATS (a renvoyer tels quels) ===")
    print(f"poste {ip} — sonde {args.sonde} — {time.strftime('%Y-%m-%d %H:%M:%S')}")
    for name, verdict, detail in results:
        print(f"{name:<46} {verdict:<12} {detail}")
    print("\nLecture : le temoin doit etre PAS COUPEE (sinon la sonde n'est pas fiable).")
    print("Une forme d'ordre est bonne si elle affiche COUPEE.")


if __name__ == "__main__":
    main()
