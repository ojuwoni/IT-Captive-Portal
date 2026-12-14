"""Lecture du contenu reel d'une table par l'API communautaire."""
import json

import httpx
import pytest

from app.pfsense.restv2 import RestV2Client


@pytest.mark.asyncio
async def test_identifiant_envoye_dans_le_corps_json(monkeypatch):
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(req.content or b"{}")
        seen["query"] = dict(req.url.params)
        # comportement releve le 14/12 : sans identifiant dans le corps -> 400
        if seen["body"].get("id") != "authorized_clients":
            return httpx.Response(400, json={"response_id": "MODEL_REQUIRES_ID"})
        return httpx.Response(200, json={"data": {
            "id": "authorized_clients", "entries": ["10.24.127.28", "192.0.2.1"]}})

    c = RestV2Client("https://pf:10443", "k")
    monkeypatch.setattr(c, "_client", lambda: httpx.AsyncClient(
        base_url="https://pf:10443", transport=httpx.MockTransport(handler),
        headers={"Content-Type": "application/json"}))
    assert await c.get_table_ips("authorized_clients") == ["10.24.127.28", "192.0.2.1"]
    assert seen["query"] == {"id": "authorized_clients"}


@pytest.mark.asyncio
async def test_contenu_en_texte_accepte(monkeypatch):
    c = RestV2Client("https://pf:10443", "k")
    monkeypatch.setattr(c, "_client", lambda: httpx.AsyncClient(
        base_url="https://pf:10443", transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"data": {"entries": "10.0.0.1 10.0.0.2"}}))))
    assert await c.get_table_ips("t") == ["10.0.0.1", "10.0.0.2"]
