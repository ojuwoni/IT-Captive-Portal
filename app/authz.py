"""Service d'autorisation : le coeur du cycle de vie (DAT v2.1 par. 6).

Deux modes par campus (champ access_mode de routing.json) :

  "alias" (historique)
    autorise(ip) : verrou campus -> ajout alias -> apply -> session Redis
    revoque(ip)  : verrou campus -> retrait alias -> apply -> suppression session

  "urltable" (liste distante)
    La liste de reference est celle des sessions Redis. Le pfSense la
    telecharge (GET /internal/tables/<campus>.txt) et le portail lui dit
    quand la recharger.
    autorise(ip) : session Redis -> ordre « recharge ta liste »
    revoque(ip)  : suppression session -> ordre « recharge ta liste »

mac_for(ip)   : MAC via table ARP du pfSense, cachee (45 s par defaut)
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys
import time

from pathlib import Path

from .config import CampusConfig, Settings
from .pfsense.base import PfSenseClient
from .pfsense.nexus import NexusStates
from .security import pfsense_verify
from .sessions import ArpCache, CampusLock, SessionStore

log = logging.getLogger("portal.authz")

# Adresse toujours presente dans une liste distante, pour qu'elle ne soit
# jamais vide : le pfSense refuse une liste vide et garderait alors
# l'ANCIENNE table (le dernier deconnecte resterait autorise). 192.0.2.1
# appartient a une plage reservee a la documentation (RFC 5737) : elle
# n'est attribuee a aucun appareil.
TABLE_PLACEHOLDER = "192.0.2.1"
# Garde-fou : si la liste passe d'au moins ce nombre d'adresses a zero d'un
# coup, on soupconne une perte de memoire (Redis) et on n'envoie pas l'ordre.
SUDDEN_EMPTY_THRESHOLD = 5


def errstr(exc: BaseException, limit: int = 200) -> str:
    """Representation toujours non vide d'une exception pour les journaux."""
    text = str(exc) or repr(exc)
    return f"{type(exc).__name__}: {text}"[:limit]


def jlog(event: str, **fields) -> None:
    """Journal structure JSON (obligation de tracabilite, DAT par. 12)."""
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "event": event, **fields}
    print(json.dumps(record, ensure_ascii=False), file=sys.stdout, flush=True)


class AuthorizationService:
    def __init__(self, redis, settings: Settings,
                 client_factory):
        """client_factory(campus: CampusConfig) -> PfSenseClient"""
        self._redis = redis
        self._settings = settings
        self._factory = client_factory
        self.store = SessionStore(redis, settings.session_ttl)
        self._arp = ArpCache(redis, settings.arp_cache_ttl)
        self._nexus: dict[str, NexusStates] = {}
        self._sync: dict[str, dict] = {}       # etat du rechargement, par campus
        self._last_count: dict[str, int] = {}  # derniere taille de liste connue

    def nexus_for(self, campus: CampusConfig) -> NexusStates | None:
        """Client Nexus du campus, si son adresse et son mot de passe sont
        configures. Garde en memoire (il conserve son jeton de session)."""
        if not campus.nexus_url:
            return None
        pw_file = Path(self._settings.secrets_dir) / f"nexus-password-{campus.id}"
        if not pw_file.is_file():
            return None
        key = f"{campus.id}|{campus.nexus_url}|{campus.nexus_device}"
        if key not in self._nexus:
            s = self._settings
            # certificat epingle propre a Nexus (<campus>-nexus.pem), sinon
            # celui du pfSense (<campus>.pem), sinon reglages generaux
            verify = pfsense_verify(f"{campus.id}-nexus", s.pfsense_certs_dir, "", False) \
                or pfsense_verify(campus.id, s.pfsense_certs_dir,
                                  s.pfsense_ca_bundle, s.pfsense_verify_tls)
            self._nexus[key] = NexusStates(
                campus.nexus_url, s.nexus_username, pw_file.read_text().strip(),
                device=campus.nexus_device, verify=verify, timeout=s.nexus_timeout)
        return self._nexus[key]

    def client_for(self, campus: CampusConfig) -> PfSenseClient:
        return self._factory(campus)

    async def mac_for(self, campus: CampusConfig, ip: str,
                      refresh: bool = False) -> str | None:
        if campus.presence != "pfsense_arp":
            return None  # reseau route : la MAC n'est pas visible d'ici
        table = None if refresh else await self._arp.get(campus.id)
        if table is None:
            table = await self.client_for(campus).get_arp_table()
            await self._arp.put(campus.id, table)
        mac = table.get(ip)
        if mac is None and not refresh:
            # l'entree peut etre plus recente que le cache : un seul refresh
            return await self.mac_for(campus, ip, refresh=True)
        return mac

    # ------------------------------------------------------- liste distante
    @staticmethod
    def uses_table(campus: CampusConfig) -> bool:
        return campus.access_mode == "urltable"

    async def table_addresses(self, campus: CampusConfig) -> list[str]:
        """La liste que le pfSense telecharge : adresses des sessions ouvertes,
        plus l'adresse de remplissage (jamais de liste vide)."""
        sessions = await self.store.all_for_campus(campus.id)
        return sorted(sessions) + [TABLE_PLACEHOLDER]

    async def sync_table(self, campus: CampusConfig) -> None:
        """Dit au pfSense de recharger la liste du campus.

        Les appels simultanes sont regroupes : un rechargement qui DEMARRE
        apres l'enregistrement d'une session la contient forcement, donc il
        sert tous ceux qui attendaient. Trente connexions dans la meme
        seconde = un ou deux rechargements, pas trente."""
        nexus = self.nexus_for(campus)
        if nexus is None:
            raise RuntimeError(f"campus {campus.id} en mode urltable sans acces Nexus "
                               "(nexus_url ou mot de passe manquant)")
        st = self._sync.setdefault(campus.id,
                                   {"lock": asyncio.Lock(), "asked": 0, "done": 0})
        st["asked"] += 1
        mine = st["asked"]
        async with st["lock"]:
            if st["done"] >= mine:
                return                       # un rechargement plus recent m'a servi
            covers = st["asked"]
            count = len(await self.store.all_for_campus(campus.id))
            last = self._last_count.get(campus.id, 0)
            if count == 0 and last >= SUDDEN_EMPTY_THRESHOLD:
                jlog("table_sync_refused", campus=campus.id, previous=last,
                     hint="liste soudain vide : memoire des sessions perdue ? "
                          "le pfSense garde sa derniere table")
                raise RuntimeError("liste des sessions soudain vide : rechargement refuse")
            await nexus.reload_table(campus.pfsense_alias)
            self._last_count[campus.id] = count
            st["done"] = covers

    # --------------------------------------------------------- cycle de vie
    async def authorize(self, campus: CampusConfig, ip: str,
                        username: str, email: str = "") -> dict:
        mac = await self.mac_for(campus, ip)
        session = {"user": username, "email": email, "mac": mac,
                   "login_time": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime())}
        if self.uses_table(campus):
            # la session d'abord (elle fait entrer l'adresse dans la liste),
            # l'ordre ensuite ; si l'ordre echoue, on ne laisse pas une
            # session sans acces
            await self.store.save(campus.id, ip, session)
            try:
                await self.sync_table(campus)
            except Exception:
                await self.store.delete(campus.id, ip)
                raise
            jlog("authorize", campus=campus.id, ip=ip, mac=mac, user=username,
                 mode="urltable")
            return session
        client = self.client_for(campus)
        # Verrou uniquement sur la lecture+ecriture de l'alias (T4 : deux
        # PATCH simultanes se perdent sans erreur). L'apply est hors verrou :
        # il applique TOUT ce qui est en attente, deux apply concurrents sont
        # inoffensifs, et le debit par campus n'est plus borne par ses ~1,6 s.
        async with CampusLock(self._redis, campus.id,
                              self._settings.campus_lock_ttl_ms,
                              self._settings.campus_lock_retry_ms):
            await client.add_ip(ip)
        await client.apply()
        await self.store.save(campus.id, ip, session)
        jlog("authorize", campus=campus.id, ip=ip, mac=mac, user=username)
        return session

    async def revoke(self, campus: CampusConfig, ip: str,
                     reason: str = "logout", defer_kill: bool = False) -> None:
        """Ferme l'acces de l'adresse et oublie la session.

        defer_kill=True : la coupure des connexions en cours n'est PAS faite
        ici ; l'appelant la lance ensuite avec cut_connections() (page de
        deconnexion : on repond a l'utilisateur d'abord, on coupe juste apres).
        """
        client = self.client_for(campus)
        if self.uses_table(campus):
            session = await self.store.get(campus.id, ip)
            await self.store.delete(campus.id, ip)
            try:
                await self.sync_table(campus)
            except Exception:
                # l'acces n'est PAS ferme : on remet la session pour que
                # l'etat affiche reste vrai et qu'un nouvel essai soit possible
                if session is not None:
                    await self.store.save(campus.id, ip, {
                        k: v for k, v in session.items()
                        if k not in ("ip", "campus", "expires_at")})
                raise
            jlog("revoke", campus=campus.id, ip=ip, reason=reason,
                 user=(session or {}).get("user"), mode="urltable")
            if not defer_kill:
                await self.cut_connections(campus, ip, client)
            return
        async with CampusLock(self._redis, campus.id,
                              self._settings.campus_lock_ttl_ms,
                              self._settings.campus_lock_retry_ms):
            await client.remove_ip(ip)
        await client.apply()
        session = await self.store.get(campus.id, ip)
        await self.store.delete(campus.id, ip)
        jlog("revoke", campus=campus.id, ip=ip, reason=reason,
             user=(session or {}).get("user"))
        if not defer_kill:
            await self.cut_connections(campus, ip, client)

    async def cut_connections(self, campus: CampusConfig, ip: str,
                              client: PfSenseClient | None = None) -> None:
        """Coupe les connexions en cours de l'IP et journalise le resultat.

        Un echec ne remet pas en cause le retrait (acces deja ferme pour les
        nouvelles connexions) : il est journalise.
        """
        nexus = self.nexus_for(campus)
        if nexus is None and not self._settings.kill_states_on_revoke:
            return
        try:
            if nexus is not None:             # API officielle : voie normale
                await nexus.kill_states(ip)
                jlog("connections_cut", campus=campus.id, ip=ip, via="nexus")
            else:
                seen = await (client or self.client_for(campus)).kill_states(ip)
                jlog("connections_cut", campus=campus.id, ip=ip, via="pfrest",
                     counted=True, seen_before=seen)
        except Exception as exc:
            jlog("kill_states_error", campus=campus.id, ip=ip,
                 error=errstr(exc))
