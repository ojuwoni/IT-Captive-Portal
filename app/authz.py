"""Service d'autorisation : le coeur du cycle de vie (DAT v2.1 par. 6).

autorise(ip)  : verrou campus -> ajout alias -> apply -> session Redis
revoque(ip)   : verrou campus -> retrait alias -> apply -> suppression session
mac_for(ip)   : MAC via table ARP du pfSense, cachee (45 s par defaut)
"""
from __future__ import annotations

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

    async def authorize(self, campus: CampusConfig, ip: str,
                        username: str, email: str = "") -> dict:
        mac = await self.mac_for(campus, ip)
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
        session = {"user": username, "email": email, "mac": mac,
                   "login_time": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime())}
        await self.store.save(campus.id, ip, session)
        jlog("authorize", campus=campus.id, ip=ip, mac=mac, user=username)
        return session

    async def revoke(self, campus: CampusConfig, ip: str,
                     reason: str = "logout", defer_kill: bool = False) -> None:
        """Retire l'adresse de l'alias et oublie la session.

        defer_kill=True : la coupure des connexions en cours n'est PAS faite
        ici ; l'appelant la lance ensuite avec cut_connections() (page de
        deconnexion : on repond a l'utilisateur d'abord, on coupe juste apres).
        """
        client = self.client_for(campus)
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

        Le nombre journalise est celui des connexions LUES avant l'ordre. La
        liste fournie par le pfSense a plusieurs minutes de retard (banc UAC
        09/12) : pour une session recente elle est vide alors que l'ordre
        coupe bien. On ecrit alors counted=false plutot qu'un zero trompeur.
        Un echec ne remet pas en cause le retrait (acces deja ferme pour les
        nouvelles connexions) : il est journalise.
        """
        nexus = self.nexus_for(campus)
        if nexus is None and not self._settings.kill_states_on_revoke:
            return
        try:
            if nexus is not None:             # API officielle : voie normale
                seen = await nexus.kill_states(ip)
                jlog("connections_cut", campus=campus.id, ip=ip, via="nexus",
                     counted=bool(seen), seen_before=seen or None)
            else:
                seen = await (client or self.client_for(campus)).kill_states(ip)
                jlog("connections_cut", campus=campus.id, ip=ip, via="pfrest",
                     counted=True, seen_before=seen)
        except Exception as exc:
            jlog("kill_states_error", campus=campus.id, ip=ip,
                 error=errstr(exc))
