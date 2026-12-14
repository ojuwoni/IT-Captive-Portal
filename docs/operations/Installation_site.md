# Installation du portail sur un site (T-SITE)

**Version 1.0 du 14/12/2026.** Établie à partir de l'installation de l'UAC,
seul site équipé à ce jour. Durée constatée à l'UAC, découverte comprise :
environ deux heures de travail réseau. Compter une heure pour un site
suivant.

Deux intervenants : l'**administrateur réseau du site** (pfSense) et
l'**administrateur du cluster** (kubectl). Les étapes sont dans l'ordre.

## Les sites

| Campus (identifiant) | Plage | pfSense | État |
|---|---|---|---|
| UAC (`uac`) | 10.24.0.0/16 | 10.24.112.34 | Équipé, banc validé |
| FSS (`fss`) | 10.17.0.0/16 | 10.17.112.34 | À faire |
| ENEAM (`eneam`) | 10.18.0.0/16 | 10.18.112.34 | À faire |
| ENS Porto-Novo (`ens_porto`) | 10.19.0.0/16 | 10.19.112.34 | À faire |
| IMSP (`imsp`) | 10.16.0.0/16 | 10.16.112.34 | À faire |
| UNA (`una`) | 10.20.0.0/16 | 10.20.112.34 | À faire |
| UNSTIM (`unstim`) | 10.21.0.0/16 | 10.21.112.34 | À faire |
| ENSBBA (`ensbba`) | 10.22.0.0/16 | 10.22.112.34 | À faire |
| ENS Natitingou (`ens_nati`) | 10.23.0.0/16 | 10.23.112.34 | À faire |
| INSTI Lokossa (`insti`) | 10.26.0.0/16 | 10.26.112.34 | À faire |
| UP Parakou (`up`) | 10.25.0.0/16 | 10.25.112.34 | À faire |

Les plages et adresses viennent de `routing.json`. **Les faire confirmer
par l'administrateur du site avant de commencer** : elles n'ont été
vérifiées que pour l'UAC.

## A. Sur le pfSense du site

### A1. Version et Nexus

- pfSense Plus 25.11 ou plus, sur matériel Netgate.
- Activer Netgate Nexus (System → Advanced → Netgate Nexus). Noter le port
  de son API (18443 à l'UAC).

### A2. Comptes d'accès pour le portail

- Un compte local dédié (à l'UAC : `portal-api-user`), droits minimaux,
  jamais `admin`. Il sert à l'API Nexus.
- Une clé pour l'API communautaire (paquet REST API), utilisée en lecture
  seule : table d'adresses, table ARP, état. Droits de lecture sur
  `diagnostics/table`, `diagnostics/arp_table`, `status/system`.
- Liste d'accès de l'API communautaire : nœuds du cluster,
  `10.29.113.10` à `10.29.113.15`. **À revérifier après chaque mise à jour
  du pfSense** : elle a été réinitialisée une fois à l'UAC.

### A3. Ouvertures depuis le cluster

Source `10.29.113.10` à `.15`, destination l'adresse interne du pfSense,
ports TCP de l'interface d'administration (10443 à l'UAC) et de l'API Nexus.
Ces ports ne doivent être joignables **ni depuis le WiFi ni depuis Internet**.

### A4. Le pfSense doit joindre le portail

Depuis Diagnostics → Command Prompt :

```
curl -s -m 10 -o /dev/null -w "%{http_code}\n" https://portal.rber.bj/health
```

Attendu : `200`. En cas de délai dépassé, le pfSense sort avec une adresse
que le datacenter ne sait pas renvoyer (cas de l'UAC). Correction : NAT
sortant, mode hybride, règle en haut de liste — interface de sortie vers le
datacenter, source « This Firewall », destination `10.29.113.20/32`,
traduction vers l'adresse interne du pfSense.

### A5. DNS

Services → DNS Resolver → Host Overrides : `portal.rber.bj` et
`auth.rber.bj` vers **`10.29.113.20`** (adresse virtuelle des HAProxy).

### A6. La liste d'autorisation

Firewall → Aliases → URLs → Add : nom `authorized_clients`, type
**URL Table (IPs)**, fréquence 1, URL = le lien du campus (étape B4).

### A7. Les règles, sur l'interface des étudiants

Dans cet ordre :

| # | Action | Source | Destination | Port |
|---|---|---|---|---|
| 1 | Autoriser | réseau des étudiants | le pfSense | 53 (DNS) |
| 2 | Autoriser | `! authorized_clients` | `10.29.113.20` | 80 et 443 |
| 3 | Autoriser | `authorized_clients` | tout | tout |
| 4 | Bloquer | réseau des étudiants | tout | tout |

Et dans Firewall → NAT → Port Forward : protocole TCP, source
`! authorized_clients`, destination toute, port 80, redirection vers
`10.29.113.20` port 80.

Tant que la règle 4 et la redirection ne sont pas actives, le réseau reste
ouvert : c'est l'interrupteur de la mise en service et du retour arrière.

## B. Sur le cluster

### B1. Certificat du pfSense

Depuis un nœud, relever l'empreinte sur les deux ports et la faire
confirmer par l'administrateur du site, par un autre canal :

```bash
for p in 10443 18443; do
  echo | openssl s_client -connect <pfSense>:$p 2>/dev/null | openssl x509 -noout -fingerprint -sha256
done
```

Puis ajouter `<campus>.pem` au ConfigMap `pfsense-certs`
(voir `Certificat_pfSense.md`).

### B2. Secrets

```bash
kubectl -n captive-portal patch secret pfsense-keys --type merge -p \
  '{"stringData":{"pfsense-key-<campus>":"<clé API>","nexus-password-<campus>":"<mot de passe>"}}'
```

Patch uniquement, jamais de suppression ni de recréation du Secret.

### B3. Configuration du campus

Dans `routing.json` (ConfigMap `campus-routing`), compléter l'entrée :

```json
"nexus_url": "https://<pfSense>:<port Nexus>",
"access_mode": "urltable",
"presence": "pfsense_arp"
```

`presence` vaut `"none"` si un routeur sépare les étudiants du pfSense
(l'adresse MAC des appareils n'y est alors pas visible).

### B4. Lien du campus

```bash
kubectl -n captive-portal exec deploy/portal -- python -c \
  "from app.main import settings, tables_token; print(f'{settings.public_base_url}/internal/tables/<campus>.txt?k={tables_token()}')"
```

Le transmettre à l'administrateur du site en privé.

## C. Validation

| # | Contrôle | Attendu |
|---|---|---|
| 1 | `curl -s https://portal.rber.bj/health` | `"status":"ok"` |
| 2 | Journal du réconciliateur, cycle suivant | une ligne `reconcile` pour le campus, `"mode": "urltable"`, sans erreur |
| 3 | Un poste se connecte au WiFi | la page du portail s'ouvre seule |
| 4 | Connexion avec un compte | Internet fonctionne ; ligne `authorize` avec `"mode": "urltable"` |
| 5 | `test_coupure_auto.py` depuis ce poste | forme « Source + destination » : COUPEE |
| 6 | Déconnexion par le portail | plus d'Internet ; lignes `revoke` puis `connections_cut` |
| 7 | L'administrateur modifie une règle, cycle suivant | `"missing_added": 0` |

## D. Ce qui reste propre à chaque site

- L'interface et la plage réelles du réseau des étudiants.
- Le port de l'API Nexus et celui de l'interface d'administration.
- La présence ou non d'un routeur entre les étudiants et le pfSense.
- La durée des baux DHCP : elle doit dépasser la durée de session (8 h),
  sinon une adresse peut changer d'appareil pendant une session.
