"""Coupure des connexions par l'API officielle Netgate Nexus.

Pourquoi : retirer une adresse de l'alias ne ferme que les NOUVELLES
connexions. L'API communautaire (pfrest) ne sait pas couper les autres :
elle charge toute la table d'etats et plante (HTTP 500, 144 548 etats,
banc UAC du 21/11). L'API officielle le fait (banc UAC du 07/12 :
suppression par filtre, HTTP 200 en 1,7 s).

Chemins (releves sur pfSense Plus de l'UAC, API « 1.0 ») :
  POST   /api/login                       identifiant et mot de passe en base64
  GET    <device>/diag/states?filter_str=<ip>
  DELETE <device>/diag/states?filter_str=<ip>
  avec <device> = /api/device/pfsense/<id>/api   (id « localhost » = le boitier)
La suppression par « srcip » seul est refusee (« dstip not specified »).

Garde-fous : l'adresse est validee ; on lit d'abord les etats que le filtre
attrape et on refuse de couper si l'un d'eux ne concerne pas exactement
cette adresse (ex. 210.24.127.28 pour 10.24.127.28). L'ordre de suppression
part meme si cette lecture est vide (elle peut etre en retard).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import time

import httpx

from .base import PfSenseError


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def ambiguous_filter(ip: str) -> bool:
    """Vrai si l'adresse est le DEBUT d'une autre adresse valide.

    Le filtre de l'API Nexus cherche un texte, pas une adresse (banc UAC
    10/12 : le filtre « 10.24.127.2 » renvoie les connexions de
    10.24.127.25). Une adresse dont le dernier nombre vaut 1 a 25 est le
    debut d'autres adresses (2 -> 20..29, 200..255 ; 25 -> 250..255) :
    couper par filtre « a l'aveugle » toucherait ces voisins."""
    last = ip.rsplit(".", 1)[-1]
    return last.isdigit() and 1 <= int(last) <= 25


def _token_expiry(token: str) -> float:
    """Echeance lue dans le jeton (JWT) ; a defaut, 5 minutes."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except Exception:
        return time.time() + 300


class NexusStates:
    def __init__(self, base_url: str, username: str, password: str,
                 device: str = "localhost", verify=True, timeout: float = 20.0):
        self._base = base_url.rstrip("/")
        self._user, self._password = username, password
        self._root = f"/api/device/pfsense/{device}/api"
        self._verify, self._timeout = verify, timeout
        self._token: str | None = None
        self._token_exp = 0.0
        self.last_note = ""       # ce que l'API a repondu a la derniere lecture

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=self._base, verify=self._verify,
                                 timeout=self._timeout,
                                 headers={"Content-Type": "application/json"})

    async def _login(self, client: httpx.AsyncClient) -> None:
        resp = await client.post("/api/login", json={
            "username": _b64(self._user), "password": _b64(self._password)})
        token = resp.json().get("token") if resp.status_code == 200 else None
        if not token:
            raise PfSenseError(f"connexion Nexus refusee : HTTP {resp.status_code} "
                               f"{resp.text[:200]}")
        self._token, self._token_exp = token, _token_expiry(token)

    async def _call(self, client: httpx.AsyncClient, method: str, path: str,
                    params: dict) -> dict:
        for attempt in (1, 2):
            if not self._token or time.time() > self._token_exp - 30:
                await self._login(client)
            resp = await client.request(
                method, self._root + path, params=params,
                headers={"Authorization": f"Bearer {self._token}"})
            if resp.status_code == 401 and attempt == 1:
                self._token = None            # jeton perime : une reconnexion
                continue
            if resp.status_code != 200:
                raise PfSenseError(f"Nexus HTTP {resp.status_code} sur {method} "
                                   f"{path} : {resp.text[:200]}")
            return resp.json()
        raise PfSenseError("Nexus : authentification impossible")

    async def kill_states(self, ip: str) -> int:
        ip = str(ipaddress.ip_address(ip))    # un filtre mal forme ne part jamais
        exact = re.compile(r"(?<![0-9.])" + re.escape(ip) + r"(?![0-9])")
        async with self._client() as client:
            data = await self._call(client, "GET", "/diag/states",
                                    {"filter_str": ip})
            states = data.get("states") or []
            # trace pour le diagnostic : cles recues, message eventuel
            self.last_note = (f"cles={sorted(data)[:8]} msg={str(data.get('msg'))[:120]} "
                              f"lus={len(states)}")
            for s in states:
                text = f"{s.get('src')} {s.get('dst')} {s.get('display')}"
                if not exact.search(text):
                    raise PfSenseError(
                        f"filtre trop large pour {ip} : attrape "
                        f"{s.get('src')} -> {s.get('dst')} ; aucune coupure")
            # Lecture vide : la liste du pfSense peut etre en retard (banc UAC
            # 09/12), donc l'ordre part quand meme... SAUF si l'adresse est le
            # debut d'une autre : sans lecture, rien ne garantit que le filtre
            # ne touchera pas un voisin. On s'abstient et on le signale.
            if not states and ambiguous_filter(ip):
                raise PfSenseError(
                    f"coupure non envoyee pour {ip} : adresse ambigue pour le "
                    "filtre et aucune connexion lue (voisins a proteger)")
            await self._call(client, "DELETE", "/diag/states", {"filter_str": ip})
            return len(states)
