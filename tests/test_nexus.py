"""Coupure des connexions par l'API officielle Nexus (banc UAC 07/12)."""
import base64
import json
import time

import httpx
import pytest

from app.pfsense.base import PfSenseError
from app.pfsense.nexus import NexusStates

IP = "10.24.127.28"


def jwt(exp):
    body = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"h.{body}.s"


def make(states, log, expire_first=False):
    seen = {"logins": 0, "calls": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        log.append((req.method, req.url.path, dict(req.url.params)))
        if req.url.path == "/api/login":
            seen["logins"] += 1
            body = json.loads(req.content)
            assert base64.b64decode(body["username"]).decode() == "portail"
            assert base64.b64decode(body["password"]).decode() == "secret"
            return httpx.Response(200, json={"token": jwt(time.time() + 600)})
        seen["calls"] += 1
        if expire_first and seen["calls"] == 1:
            return httpx.Response(401, json={"errmsg": "expired"})
        assert req.headers["authorization"].startswith("Bearer h.")
        assert req.url.path == "/api/device/pfsense/localhost/api/diag/states"
        if req.method == "GET":
            return httpx.Response(200, json={"states": states})
        return httpx.Response(200, json={"result": "States deletion successful"})

    n = NexusStates("https://pf:18443", "portail", "secret")
    n._client = lambda: httpx.AsyncClient(base_url="https://pf:18443",
                                          transport=httpx.MockTransport(handler))
    return n, seen


def st(src, dst):
    return {"interface": "LAN", "proto": "tcp", "src": src, "dst": dst,
            "display": "", "state": "ESTABLISHED"}


@pytest.mark.asyncio
async def test_coupe_par_filtre_et_compte():
    log = []
    n, seen = make([st(IP, "10.29.113.20"), st(f"{IP}:5000", "157.240.1.1:443")], log)
    assert await n.kill_states(IP) == 2
    deletes = [c for c in log if c[0] == "DELETE"]
    assert deletes == [("DELETE", "/api/device/pfsense/localhost/api/diag/states",
                        {"filter_str": IP})]
    assert await n.kill_states(IP) == 2 and seen["logins"] == 1   # jeton reutilise


@pytest.mark.asyncio
async def test_lecture_vide_l_ordre_part_quand_meme():
    log = []
    n, _ = make([], log)
    assert await n.kill_states(IP) == 0
    assert [c[2] for c in log if c[0] == "DELETE"] == [{"filter_str": IP}]


@pytest.mark.asyncio
async def test_filtre_trop_large_aucune_coupure():
    log = []
    n, _ = make([st(f"{IP}:1", "1.1.1.1:443"), st("210.24.127.28:1", "1.1.1.1:443")], log)
    with pytest.raises(PfSenseError):
        await n.kill_states(IP)
    assert not [c for c in log if c[0] == "DELETE"]


@pytest.mark.asyncio
async def test_jeton_perime_une_reconnexion():
    log = []
    n, seen = make([st(IP, "8.8.8.8:53")], log, expire_first=True)
    assert await n.kill_states(IP) == 1 and seen["logins"] == 2


@pytest.mark.asyncio
async def test_adresse_invalide_ne_part_jamais():
    n, _ = make([], [])
    with pytest.raises(ValueError):
        await n.kill_states("0.0.0.0/0")


@pytest.mark.asyncio
async def test_adresse_ambigue_sans_lecture_pas_de_coupure():
    """10.24.127.2 est le debut de 10.24.127.25 : jamais de coupure a l'aveugle."""
    log = []
    n, _ = make([], log)
    with pytest.raises(PfSenseError):
        await n.kill_states("10.24.127.2")
    assert not [c for c in log if c[0] == "DELETE"]


@pytest.mark.asyncio
async def test_adresse_ambigue_le_voisin_bloque_la_coupure():
    log = []
    n, _ = make([st("10.24.127.25:1", "1.1.1.1:443")], log)
    with pytest.raises(PfSenseError):
        await n.kill_states("10.24.127.2")
    assert not [c for c in log if c[0] == "DELETE"]


def test_adresses_ambigues():
    from app.pfsense.nexus import ambiguous_filter
    assert [ambiguous_filter(f"10.0.0.{n}") for n in (0, 1, 2, 25, 26, 28, 100, 255)] == \
        [False, True, True, True, False, False, False, False]
