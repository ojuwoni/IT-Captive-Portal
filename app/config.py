"""Configuration du portail captif v2.

Deux sources :
- variables d'environnement / fichiers montes (Settings)
- table de routing multi-campus (routing.json, ConfigMap en production)
"""
from __future__ import annotations

import ipaddress
import json
import threading
from dataclasses import dataclass
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Portail Captif SSO RBER"
    public_base_url: str = "https://portal.rber.bj"
    secret_key: str = ""  # OBLIGATOIRE en production (cookie de session)
    debug: bool = False

    # Keycloak (RBERConnect)
    keycloak_url: str = "https://auth.rber.bj"
    keycloak_realm: str = "RBERConnect"
    keycloak_client_id: str = "captive-portal"
    keycloak_client_secret: str = ""
    keycloak_client_secret_file: str = ""  # prioritaire si present (Secret K8s)
    # Compte de service du reconciler (lecture seule)
    keycloak_admin_client_id: str = "portal-reconciler"
    keycloak_admin_client_secret: str = ""
    keycloak_admin_client_secret_file: str = ""

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # Sessions / autorisations
    session_ttl: int = 28800          # duree d'autorisation (s) — 8 h
    campus_lock_ttl_ms: int = 5000    # verrou d'ecriture d'alias par campus
    campus_lock_retry_ms: int = 50    # attente entre deux essais de verrou
    arp_cache_ttl: int = 45           # cache des lectures ARP (secondes)
    # Jeton d'IP (transmission de l'IP reelle de la jambe HTTP a la jambe HTTPS)
    ip_token_ttl: int = 300           # validite du jeton dans le lien (s)
    verified_ip_ttl: int = 900        # duree pendant laquelle la session s'en souvient (s)
    stale_session_grace: int = 30  # s ; cf. docs/CONFIGURATION.md
    nexus_username: str = "admin"     # compte de l'API officielle Nexus (cf. docs)
    nexus_timeout: float = 20.0
    kill_states_on_revoke: bool = False  # cf. docs/CONFIGURATION.md (API etats inutilisable sur grosse table, 21/11)
    # Adresse HTTP ou renvoyer un client arrive directement en HTTPS sans
    # jeton, pour qu'il en obtienne un. Vide = pas de renvoi (page d'information).
    # Le nom doit pointer sur le HAProxy et NE PAS figurer dans host_known.
    bounce_url: str = ""
    rate_limit_enabled: bool = True
    rate_limit_per_minute: int = 20   # /login et /callback, par IP
    keycloak_admin_page_size: int = 100  # pagination des sessions (reconciler)
    # Controles de presence du reconciler (toutes les 5 min) :
    mac_check_enabled: bool = True    # revoque si la MAC d'une IP a change
    idle_grace_cycles: int = 4        # cycles d'absence ARP avant revocation
                                      # (4 x 5 min = ~20 min ; 0 = desactive)

    # Fichiers / repertoires
    routing_path: str = "config/routing.json"
    secrets_dir: str = "secrets"      # cles API pfSense (1 fichier par campus)
    themes_dir: str = "themes"
    templates_dir: str = "templates"
    static_dir: str = "static"

    # pfSense : "restv2" (production) ou "mock" (developpement sans firewall)
    pfsense_mode: str = "restv2"

    # Reseau
    # Relais de confiance : pods/noeuds du cluster + les deux HAProxy externes
    trusted_proxies: str = "127.0.0.1/32,10.42.0.0/16,10.29.113.21/32,10.29.113.22/32"
    pfsense_verify_tls: bool = True
    pfsense_ca_bundle: str = ""       # CA interne RBER (chemin), sinon store systeme
    pfsense_timeout: float = 10.0
    # Certificats epingles : <dossier>/<campus>.pem = LE certificat du pfSense
    # de ce campus (auto-signe). S'il existe, c'est le seul certificat accepte
    # pour ce campus ; sinon verification standard (pfsense_ca_bundle / systeme).
    pfsense_certs_dir: str = "pfsense-certs"

    def keycloak_secret(self) -> str:
        if self.keycloak_client_secret_file:
            return Path(self.keycloak_client_secret_file).read_text().strip()
        return self.keycloak_client_secret

    def keycloak_admin_secret(self) -> str:
        if self.keycloak_admin_client_secret_file:
            return Path(self.keycloak_admin_client_secret_file).read_text().strip()
        return self.keycloak_admin_client_secret

    @property
    def keycloak_issuer(self) -> str:
        return f"{self.keycloak_url}/realms/{self.keycloak_realm}"

    @property
    def keycloak_metadata_url(self) -> str:
        return f"{self.keycloak_issuer}/.well-known/openid-configuration"

    @property
    def public_host(self) -> str:
        return self.public_base_url.split("://", 1)[-1].split("/", 1)[0].lower()

    def trusted_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets = []
        for part in self.trusted_proxies.split(","):
            part = part.strip()
            if part:
                nets.append(ipaddress.ip_network(part, strict=False))
        return nets


@dataclass(frozen=True)
class CampusConfig:
    id: str
    site: str
    universite: str
    subnet: str
    pfsense_url: str
    pfsense_alias: str
    api_key_secret: str
    theme: str
    # Source de presence IP<->MAC du site :
    #  "pfsense_arp" : reseau plat, les MAC clients sont dans l'ARP du pfSense
    #  "none"        : reseau route (core switch L3 entre clients et pfSense),
    #                  aucune MAC visible -> controles MAC/inactivite desactives
    presence: str = "pfsense_arp"
    # API officielle Netgate Nexus du site, pour couper les connexions en
    # cours au retrait d'une adresse. Vide = pas de coupure par Nexus.
    #   nexus_url    : ex. "https://10.24.112.34:18443"
    #   nexus_device : identifiant de l'equipement ("localhost" = le boitier)
    # Mot de passe : fichier <secrets_dir>/nexus-password-<campus>.
    nexus_url: str = ""
    nexus_device: str = "localhost"
    # Comment le portail ouvre et ferme l'acces sur ce campus :
    #  "alias"    : il reecrit l'alias par l'API communautaire (historique ;
    #               12,6 s par connexion a 5 000 adresses, mesure du 10/12)
    #  "urltable" : « liste distante » — l'alias est de type URL Table, le
    #               pfSense telecharge la liste aupres du portail et le
    #               portail lui dit de la recharger (0,5 s a 10 000 adresses).
    #               Exige nexus_url. Voir docs/operations/Liste_distante.md
    access_mode: str = "alias"

    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.subnet, strict=False)

    def contains(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.network()
        except ValueError:
            return False


class CampusRouting:
    """Table de routing des campus, rechargee si le fichier change (ConfigMap)."""

    def __init__(self, path: str):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._mtime: float = -1.0
        self._campuses: dict[str, CampusConfig] = {}
        self.reload()

    def reload(self) -> None:
        mtime = self._path.stat().st_mtime
        with self._lock:
            if mtime == self._mtime:
                return
            raw = json.loads(self._path.read_text())
            self._campuses = {
                cid.lower(): CampusConfig(id=cid.lower(), **cfg)
                for cid, cfg in raw.items()
            }
            self._mtime = mtime

    def _fresh(self) -> dict[str, CampusConfig]:
        try:
            self.reload()
        except OSError:
            pass  # fichier momentanement absent : on garde la table courante
        return self._campuses

    def get(self, campus_id: str | None) -> CampusConfig | None:
        if not campus_id:
            return None
        return self._fresh().get(campus_id.strip().lower())

    def all(self) -> list[CampusConfig]:
        return list(self._fresh().values())

    def find_by_ip(self, ip: str) -> CampusConfig | None:
        for campus in self._fresh().values():
            if campus.contains(ip):
                return campus
        return None


settings = Settings()
