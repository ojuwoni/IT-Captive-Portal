"""Coupure des connexions par l'API officielle Netgate Nexus.

Pourquoi : retirer une adresse de l'alias ne ferme que les NOUVELLES
connexions. L'API communautaire (pfrest) ne sait pas couper les autres :
elle charge toute la table d'etats et plante (HTTP 500, 144 548 etats,
banc UAC du 21/11). L'API officielle le fait.

Ordre utilise (valide sur le banc UAC le 10/12 par test automatique) :
  DELETE <device>/diag/states?srcip=<ip>&dstip=0.0.0.0/0   connexions DEPUIS l'adresse
  DELETE <device>/diag/states?srcip=0.0.0.0/0&dstip=<ip>   connexions VERS l'adresse
  avec <device> = /api/device/pfsense/<id>/api   (id « localhost » = le boitier)
  et   POST /api/login   (identifiant et mot de passe en base64)

Pourquoi cette forme et pas le filtre texte (filter_str) :
  - le filtre cherche un TEXTE : « 10.24.127.2 » attrape 10.24.127.25
    (banc 10/12) ; source + destination designent des adresses ;
  - teste : l'ordre pour 10.24.127.2 n'a touche ni .25 ni .28 (09/12) et
    l'ordre pour 10.24.127.33 a coupe sa connexion en 6 s (10/12) ;
  - aucune lecture prealable de la table d'etats : la liste fournie par le
    pfSense a plusieurs minutes de retard et sa lecture coute 3 a 15 s sur
    un pare-feu charge.
Formes rejetees : srcip seul (« dstip not specified »), filter_str « ip: »
(« invalid filter »).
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
                    params: dict | None = None, body: dict | None = None) -> dict:
        for attempt in (1, 2):
            if not self._token or time.time() > self._token_exp - 30:
                await self._login(client)
            resp = await client.request(
                method, self._root + path, params=params, json=body,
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
        """Coupe toutes les connexions depuis et vers l'adresse. Retourne le
        nombre d'ordres acceptes (2 attendus)."""
        ip = str(ipaddress.ip_address(ip))    # jamais de reseau ni de texte libre
        if ipaddress.ip_address(ip).is_unspecified:
            raise ValueError("adresse non specifiee")
        any_ = "0.0.0.0/0" if ":" not in ip else "::/0"
        async with self._client() as client:
            await self._call(client, "DELETE", "/diag/states",
                             {"srcip": ip, "dstip": any_})
            await self._call(client, "DELETE", "/diag/states",
                             {"srcip": any_, "dstip": ip})
        return 2

    async def reload_table(self, name: str) -> None:
        """Dit au pfSense de retelecharger la liste d'un alias « URL Table »
        et de mettre sa table a jour (ordre « update »).

        Mesure banc UAC 10/12 : 0,3 s pour l'ordre, table a jour en 0,5 s,
        de 1 000 a 10 000 adresses, sans reecriture de la configuration.
        A savoir : pour ce type de table, l'API Nexus n'affiche pas le
        contenu (entries toujours vide) ; le lire par l'API communautaire."""
        if not re.fullmatch(r"[A-Za-z0-9_]{1,31}", name):
            raise ValueError(f"nom de table invalide : {name!r}")
        async with self._client() as client:
            await self._call(client, "POST", f"/diag/tables/{name}",
                             body={"action": "update"})
