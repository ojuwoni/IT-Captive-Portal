"""Mode « liste distante » : le pfSense telecharge la liste, le portail
lui dit quand la recharger (mesure banc UAC 10/12 : 0,5 s a 10 000 adresses)."""
import asyncio
import dataclasses

import pytest

from app import main
from app.authz import TABLE_PLACEHOLDER
from app.reconciler import reconcile_campus
from tests.test_logout import CLIENT, bench, connect, https  # noqa: F401


class FakeNexus:
    """Se comporte comme le pfSense : a l'ordre « update », il retelecharge
    la liste du portail et remplace sa table."""

    def __init__(self, pf, delay=0.0):
        self.pf, self.delay = pf, delay
        self.reloads, self.killed, self.fail = 0, [], False

    async def reload_table(self, name):
        assert name == "authorized_clients"
        if self.fail:
            raise RuntimeError("pfSense injoignable")
        self.reloads += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        campus = main.routing.get("uac")
        self.pf.table = set(await main.authz.table_addresses(campus))

    async def kill_states(self, ip):
        self.killed.append(ip)
        return 2


@pytest.fixture()
def table_bench(bench, monkeypatch):
    uac = dataclasses.replace(main.routing.get("uac"), access_mode="urltable",
                              nexus_url="https://pf:18443")
    monkeypatch.setitem(main.routing._campuses, "uac", uac)
    pf = main._mock_clients.setdefault("uac", main.MockPfSenseClient())
    nexus = FakeNexus(pf)
    monkeypatch.setattr(main.authz, "nexus_for", lambda campus: nexus)
    main.authz._sync.clear()
    main.authz._last_count.clear()
    return bench, pf, nexus


def test_connexion_passe_par_la_liste_pas_par_l_alias(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    assert pf.alias == set() and pf.applied == 0          # aucune ecriture d'alias
    assert pf.table == {CLIENT, TABLE_PLACEHOLDER} and nexus.reloads == 1
    assert "Connexion reussie" in client.get("/success", headers=https()).text


def test_deconnexion_retire_de_la_liste_et_coupe(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    r = client.get("/logout", headers=https())
    assert r.status_code == 200
    assert pf.table == {TABLE_PLACEHOLDER}                # jamais vide
    assert nexus.killed == [CLIENT] and pf.alias == set()


def test_ordre_refuse_a_la_connexion_pas_de_session_fantome(table_bench):
    client, pf, nexus = table_bench
    nexus.fail = True
    r = client.get("http://neverssl.com/", headers={
        "host": "neverssl.com", "x-forwarded-for": f"{CLIENT}, 10.42.12.0"})
    token = r.headers["location"].split("&t=")[1]
    client.get(f"/?campus=uac&t={token}", headers=https())
    client.get("/login?campus=uac", headers=https())
    r = client.get("/callback?code=x&state=y", headers=https())
    assert r.status_code == 502
    assert asyncio.run(main.authz.store.get("uac", CLIENT)) is None


def test_ordre_refuse_a_la_deconnexion_la_session_reste(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    nexus.fail = True
    r = client.get("/logout", headers=https())
    assert r.status_code == 502 and CLIENT in pf.table
    assert asyncio.run(main.authz.store.get("uac", CLIENT))["user"] == "gildas"
    nexus.fail = False                                     # un nouvel essai aboutit
    assert client.get("/logout", headers=https()).status_code == 200
    assert pf.table == {TABLE_PLACEHOLDER}


def test_arrivees_simultanees_regroupees(table_bench):
    _, pf, nexus = table_bench
    nexus.delay = 0.05
    campus = main.routing.get("uac")

    async def rush():
        await asyncio.gather(*[
            main.authz.authorize(campus, f"10.24.3.{i}", f"etu{i}") for i in range(1, 31)])

    asyncio.run(rush())
    assert {f"10.24.3.{i}" for i in range(1, 31)} <= pf.table
    assert nexus.reloads <= 3                              # 30 connexions, 2 ou 3 rechargements


def test_liste_soudain_vide_rechargement_refuse(table_bench):
    _, pf, nexus = table_bench
    campus = main.routing.get("uac")
    main.authz._last_count["uac"] = 40                     # 40 sessions au dernier ordre
    with pytest.raises(RuntimeError):
        asyncio.run(main.authz.sync_table(campus))         # ... et plus aucune : suspect
    assert nexus.reloads == 0


def test_dernier_utilisateur_qui_part_n_est_pas_suspect(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    assert client.get("/logout", headers=https()).status_code == 200


def test_reconciliation_session_expiree_retiree_de_la_table(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    campus = main.routing.get("uac")

    async def go():
        await main.authz.store.delete("uac", CLIENT)      # expiration de la session (8 h)
        return await reconcile_campus(main.authz, main.authz._redis, campus, None)

    res = asyncio.run(go())
    assert res["mode"] == "urltable" and res["stale_removed"] == 1 and res["resynced"]
    assert pf.table == {TABLE_PLACEHOLDER} and nexus.killed == [CLIENT]


def test_reconciliation_compte_keycloak_termine(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    campus = main.routing.get("uac")
    res = asyncio.run(reconcile_campus(main.authz, main.authz._redis, campus, set()))
    assert res["kc_expired_removed"] == 1 and pf.table == {TABLE_PLACEHOLDER}
    assert nexus.killed == [CLIENT]


def test_reconciliation_table_incomplete_rechargee(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    pf.table = {TABLE_PLACEHOLDER}                         # le pfSense a perdu sa table
    campus = main.routing.get("uac")
    res = asyncio.run(reconcile_campus(main.authz, main.authz._redis, campus, {"gildas"}))
    assert res["missing_added"] == 1 and CLIENT in pf.table and nexus.killed == []


def test_reconciliation_rien_a_faire_aucun_ordre(table_bench):
    client, pf, nexus = table_bench
    connect(client)
    before = nexus.reloads
    campus = main.routing.get("uac")
    res = asyncio.run(reconcile_campus(main.authz, main.authz._redis, campus, {"gildas"}))
    assert not res["resynced"] and nexus.reloads == before
