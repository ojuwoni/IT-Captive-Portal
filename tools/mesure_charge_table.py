#!/usr/bin/env python3
"""Mesure de la « liste distante » — Portail captif RBER (v1.1, 10/12/2026).

Contexte : la mesure du 10/12 a montre que l'ouverture d'acces actuelle
(ecriture d'un alias par l'API communautaire) coute 12,6 s a 5 000 adresses.
On essaie un autre mecanisme : un alias de type « URL Table (IPs) ». Le
pfSense telecharge la liste des adresses aupres du portail et met sa table
a jour, sans reecrire sa configuration.

Ce script mesure, pour 1 000, 5 000 et 10 000 adresses :
  - le temps entre l'ordre « recharge ta liste » et la table a jour ;
  - le temps pour UNE connexion (une adresse de plus) ;
  - le debit sur une rafale de 10 connexions ;
  - le temps pour UNE deconnexion (une adresse de moins) ;
  - la survie de la table a un rechargement des regles du pare-feu.

v1.1 : le diagnostic du 10/12 a montre que l'ordre « update » recharge bien
la table (1 -> 5 adresses en moins de 2 s), mais que l'API officielle
n'affiche pas le contenu de ce type de table (entries toujours vide, retrait
unitaire indisponible). Le contenu est donc lu par l'API communautaire
(GET /api/v2/diagnostics/table), et la deconnexion est mesuree comme un
rechargement avec une adresse en moins.

Il travaille sur un alias DE TEST, qu'aucune regle n'utilise, rempli
d'adresses fictives (10.250.x.y). Il ne touche pas a l'alias du portail.

A lancer DANS un pod du portail :

  1) Obtenir le lien a donner a Harris pour creer l'alias de test :
     kubectl -n captive-portal exec -i deploy/portal -- \
         python - --lien < mesure_charge_table.py

  2) Une fois l'alias cree par Harris, lancer la mesure :
     kubectl -n captive-portal exec -i deploy/portal -- \
         python - --campus uac --alias charge_test_url < mesure_charge_table.py
"""
import argparse
import asyncio
import base64
import json
import statistics
import sys
import time

import logging

import httpx


def b64(t):
    return base64.b64encode(t.encode()).decode()


class Nexus:
    def __init__(self, base, user, password, device, verify, timeout):
        self.root = f"/api/device/pfsense/{device}/api"
        self.user, self.password, self.token = user, password, None
        self.c = httpx.AsyncClient(base_url=base.rstrip("/"), verify=verify,
                                   timeout=timeout,
                                   headers={"Content-Type": "application/json"})

    async def login(self):
        r = await self.c.post("/api/login", json={"username": b64(self.user),
                                                  "password": b64(self.password)})
        if r.status_code != 200 or not r.json().get("token"):
            raise RuntimeError(f"connexion Nexus refusee : HTTP {r.status_code} {r.text[:200]}")
        self.token = r.json()["token"]

    async def call(self, method, path, **kw):
        t0 = time.perf_counter()
        r = await self.c.request(method, self.root + path,
                                 headers={"Authorization": f"Bearer {self.token}"}, **kw)
        dt = time.perf_counter() - t0
        try:
            body = r.json()
        except ValueError:
            body = {"texte": r.text[:300]}
        return r.status_code, body, dt


COUNTER = {}


async def count_entries(name):
    """Nombre reel d'adresses dans la table, lu par l'API communautaire."""
    pf = COUNTER["client"]
    r = await pf.get("/api/v2/diagnostics/table", params={"id": name})
    if r.status_code != 200:
        raise RuntimeError(f"lecture pfrest de la table {name} : HTTP {r.status_code} {r.text[:200]}")
    e = r.json().get("data", {}).get("entries")
    return len(e) if isinstance(e, list) else len((e or "").split())


async def table(nx, name):
    st, body, dt = await nx.call("GET", f"/diag/tables/{name}")
    if st != 200:
        raise RuntimeError(f"lecture de la table {name} : HTTP {st} {json.dumps(body)[:300]}")
    return body, dt


async def reload_and_wait(nx, name, action, expected, limit=90.0):
    """Envoie l'ordre de rechargement puis attend que la table ait `expected`
    entrees. Retourne (temps de l'ordre, temps total, nombre final)."""
    t0 = time.perf_counter()
    st, body, t_order = await nx.call("POST", f"/diag/tables/{name}",
                                      json={"action": action})
    if st != 200:
        raise RuntimeError(f"ordre « {action} » refuse : HTTP {st} {json.dumps(body)[:300]}")
    count = await count_entries(name)
    while count != expected and time.perf_counter() - t0 < limit:
        await asyncio.sleep(0.2)
        count = await count_entries(name)
    return t_order, time.perf_counter() - t0, count


def med(v):
    return round(statistics.median(v), 2)


async def measure(nx, redis, name, action, n, repeats, burst):
    res = {"taille": n}
    print(f"\n=== Table a {n} adresses ===", flush=True)

    await redis.set("tabletest:size", n)
    t_order, t_total, count = await reload_and_wait(nx, name, action, n)
    res.update(remplissage_ordre_s=round(t_order, 2),
               remplissage_total_s=round(t_total, 2), remplissage_obtenu=count)
    print(f"remplissage : ordre {res['remplissage_ordre_s']} s, table a jour en "
          f"{res['remplissage_total_s']} s ({count} entrees)", flush=True)
    if count != n:
        res["arret"] = f"la table a {count} entrees au lieu de {n}"
        print("  -> la table n'a pas pris la liste : mesure arretee pour cette taille")
        return res

    # 1. Une connexion = une adresse de plus dans la liste, puis rechargement
    totals, size = [], n
    for _ in range(repeats):
        size += 1
        await redis.set("tabletest:size", size)
        _, t, c = await reload_and_wait(nx, name, action, size)
        if c != size:
            res["arret"] = f"ajout non pris en compte ({c} au lieu de {size})"
            return res
        totals.append(t)
    res["connexion_total_s"] = med(totals)
    print(f"1 connexion : {res['connexion_total_s']} s (mediane de {repeats})", flush=True)

    # 2. Rafale
    t0 = time.perf_counter()
    for _ in range(burst):
        size += 1
        await redis.set("tabletest:size", size)
        await reload_and_wait(nx, name, action, size)
    total = time.perf_counter() - t0
    res.update(rafale_connexions=burst, rafale_total_s=round(total, 1),
               debit_connexions_par_minute=round(burst / total * 60))
    print(f"rafale de {burst} : {res['rafale_total_s']} s -> "
          f"{res['debit_connexions_par_minute']} connexions/minute", flush=True)

    # 3. Deconnexion = une adresse de moins dans la liste, puis rechargement
    size -= 1
    await redis.set("tabletest:size", size)
    _, t, c = await reload_and_wait(nx, name, action, size)
    res.update(deconnexion_total_s=round(t, 2), deconnexion_effective=(c == size))
    print(f"1 deconnexion : {res['deconnexion_total_s']} s, "
          f"{'adresse retiree' if c == size else 'ADRESSE TOUJOURS PRESENTE'}", flush=True)

    # 4. Cout d'une lecture du contenu (pour interpreter les temps ci-dessus)
    t0 = time.perf_counter()
    await count_entries(name)
    res["lecture_table_s"] = round(time.perf_counter() - t0, 2)
    return res


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--lien", action="store_true",
                   help="afficher le lien a donner pour creer l'alias de test, puis quitter")
    p.add_argument("--campus", default="uac")
    p.add_argument("--alias", default="charge_test_url")
    p.add_argument("--sizes", default="1000,5000,10000")
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--burst", type=int, default=10)
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--sans-rechargement-regles", action="store_true",
                   help="ne pas tester la survie a un rechargement des regles")
    a = p.parse_args()

    from pathlib import Path
    logging.getLogger("httpx").setLevel(logging.WARNING)   # pas une ligne par appel
    from app.config import settings
    from app.main import _api_key, authz, make_client, routing, tables_token
    link = f"{settings.public_base_url}/internal/tables/_test.txt?k={tables_token()}"
    if a.lien:
        print("Lien a utiliser pour l'alias de test (type « URL Table (IPs) ») :")
        print(link)
        print("Ce lien contient un jeton : le transmettre a Harris directement, "
              "pas dans un groupe.")
        return

    if "test" not in a.alias.lower():
        sys.exit(f"REFUS : {a.alias!r} n'est pas un alias de test")
    campus = routing.get(a.campus)
    if campus is None or not campus.nexus_url:
        sys.exit(f"campus {a.campus!r} inconnu ou sans nexus_url dans routing.json")
    if a.alias == campus.pfsense_alias:
        sys.exit("REFUS : c'est l'alias du portail pour ce campus")
    pw = Path(settings.secrets_dir) / f"nexus-password-{campus.id}"
    if not pw.is_file():
        sys.exit(f"mot de passe Nexus absent ({pw.name})")

    nexus_client = authz.nexus_for(campus)
    nx = Nexus(campus.nexus_url, settings.nexus_username, pw.read_text().strip(),
               campus.nexus_device, nexus_client._verify, a.timeout)
    redis = authz._redis
    COUNTER["client"] = httpx.AsyncClient(
        base_url=campus.pfsense_url, verify=nexus_client._verify, timeout=a.timeout,
        headers={"X-API-Key": _api_key(campus)})
    results, stop, action = [], None, None
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        await nx.login()
        info, dt = await table(nx, a.alias)
        action = info.get("avail_action") or ""
        print(f"pfSense {campus.nexus_url} — table {a.alias} — debut {started}")
        print(f"etat initial : {await count_entries(a.alias)} entree(s), lecture Nexus {dt:.2f} s, "
              f"action disponible = {action!r} ({info.get('action_descr')}), "
              f"derniere mise a jour = {info.get('last_update')}", flush=True)
        if not action:
            raise RuntimeError("la table n'annonce aucune action de rechargement : "
                               "verifier que l'alias est bien de type « URL Table (IPs) »")
        for n in [int(x) for x in a.sizes.split(",")]:
            results.append(await measure(nx, redis, a.alias, action, n, a.repeats, a.burst))

        if not a.sans_rechargement_regles and results and "arret" not in results[-1]:
            # La table doit survivre a un rechargement des regles (ce que
            # declenche n'importe quelle modification faite par un administrateur).
            n_before = await count_entries(a.alias)
            t0 = time.perf_counter()
            await make_client(campus).apply()
            t_apply = time.perf_counter() - t0
            await asyncio.sleep(2)
            n_after = await count_entries(a.alias)
            results.append({"rechargement_des_regles_s": round(t_apply, 2),
                            "entrees_avant": n_before, "entrees_apres": n_after,
                            "table_conservee": n_after == n_before})
            print(f"\nrechargement des regles : {t_apply:.2f} s — entrees avant {n_before}, "
                  f"apres {n_after}", flush=True)
    except Exception as exc:
        stop = f"{type(exc).__name__}: {exc}"
        print(f"\nARRET : {stop}", flush=True)
    finally:
        try:                                  # ramener la table de test a 1 adresse fictive
            await redis.set("tabletest:size", 1)
            if nx.token and action:
                _, _, c = await reload_and_wait(nx, a.alias, action, 1, limit=30)
                print(f"\nnettoyage : table de test ramenee a {c} entree(s)", flush=True)
            await redis.delete("tabletest:size")
        except Exception as exc:
            print(f"\nNETTOYAGE INCOMPLET ({exc}) : sans gravite, aucune regle "
                  f"n'utilise {a.alias}", flush=True)
        await nx.c.aclose()
        await COUNTER["client"].aclose()

    print("\n=== RESULTATS (a renvoyer tels quels) ===")
    print(json.dumps({"debut": started, "pfsense": campus.nexus_url, "table": a.alias,
                      "action": action, "arret": stop, "mesures": results},
                     indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
