"""Coupure des connexions par l'API officielle Nexus (banc UAC 10/12)."""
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


def make(log, expire_first=False, fail=False):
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
        if fail:
            return httpx.Response(400, json={"errmsg": "dstip not specified"})
        assert req.headers["authorization"].startswith("Bearer h.")
        assert req.url.path == "/api/device/pfsense/localhost/api/diag/states"
        return httpx.Response(200, json={"result": "State deletion successful"})

    n = NexusStates("https://pf:18443", "portail", "secret")
    n._client = lambda: httpx.AsyncClient(base_url="https://pf:18443",
                                          transport=httpx.MockTransport(handler))
    return n, seen


@pytest.mark.asyncio
async def test_deux_ordres_source_et_destination_sans_lecture():
    log = []
    n, seen = make(log)
    assert await n.kill_states(IP) == 2
    calls = [c for c in log if c[1].endswith("/diag/states")]
    assert [c[0] for c in calls] == ["DELETE", "DELETE"]          # aucune lecture
    assert calls[0][2] == {"srcip": IP, "dstip": "0.0.0.0/0"}
    assert calls[1][2] == {"srcip": "0.0.0.0/0", "dstip": IP}
    assert all("filter_str" not in c[2] for c in calls)
    await n.kill_states(IP)
    assert seen["logins"] == 1                                     # jeton reutilise


@pytest.mark.asyncio
async def test_adresse_debut_d_une_autre_meme_ordre_exact():
    """10.24.127.2 (debut de 10.24.127.25) : l'ordre designe l'adresse, pas un texte."""
    log = []
    n, _ = make(log)
    await n.kill_states("10.24.127.2")
    assert log[-2][2] == {"srcip": "10.24.127.2", "dstip": "0.0.0.0/0"}


@pytest.mark.asyncio
async def test_jeton_perime_une_reconnexion():
    log = []
    n, seen = make(log, expire_first=True)
    assert await n.kill_states(IP) == 2 and seen["logins"] == 2


@pytest.mark.asyncio
async def test_refus_du_pfsense_remonte_en_erreur():
    n, _ = make([], fail=True)
    with pytest.raises(PfSenseError):
        await n.kill_states(IP)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["0.0.0.0/0", "0.0.0.0", "", "10.24.127", "tout"])
async def test_adresse_invalide_ne_part_jamais(bad):
    log = []
    n, _ = make(log)
    with pytest.raises(ValueError):
        await n.kill_states(bad)
    assert not log
