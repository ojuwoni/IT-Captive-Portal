# Ouverture d'accès par « liste distante » (mode `urltable`)

## Pourquoi

Mesures du 10/12/2026 sur le pfSense UAC, en heure de pointe :

| À 5 000 adresses autorisées | Alias classique (API communautaire) | Liste distante (API Nexus) |
|---|---|---|
| Attente pour une connexion | 12,6 s | 0,48 s |
| Connexions par minute, une par une | 5 | 119 |
| À 10 000 adresses | 24 s | 0,55 s |

L'écriture d'un alias classique coûte 2,3 ms par adresse déjà présente :
l'API revérifie toute la liste à chaque connexion. Besoin de l'UAC :
4 000 appareils, 70 à 200 connexions par minute.

## Principe

1. L'alias du portail sur le pfSense est de type **URL Table (IPs)**. Le
   pfSense télécharge la liste des adresses autorisées auprès du portail :
   `https://portal.rber.bj/internal/tables/<campus>.txt?k=<jeton>`.
2. La liste de référence est celle des sessions ouvertes, dans le portail.
3. À chaque connexion ou déconnexion, le portail met sa liste à jour puis
   envoie au pfSense l'ordre « recharge ta liste » (API Nexus, action
   `update` sur la table). Le pfSense remplace sa table, sans réécrire sa
   configuration ni recharger ses règles.
4. Toutes les 5 minutes, le réconciliateur compare la table du pfSense à
   la référence, fait recharger si elles diffèrent, et coupe les
   connexions des adresses sorties.

Les connexions simultanées sont regroupées : un rechargement sert tous
ceux qui attendaient.

## Ce qu'il faut savoir

- **La liste n'est jamais vide.** Elle contient toujours `192.0.2.1`,
  adresse réservée à la documentation (RFC 5737), attribuée à aucun
  appareil. Le pfSense refuse une liste vide et garderait l'ancienne table.
- **L'API Nexus n'affiche pas le contenu** de ce type de table (`entries`
  toujours vide). Le portail le lit par l'API communautaire
  (`GET /api/v2/diagnostics/table?id=<alias>`).
- **Pas de retrait unitaire** pour ce type de table : une déconnexion est
  un rechargement avec une adresse en moins.
- **Si le pfSense ne joint plus le portail**, il garde sa dernière table :
  les connectés le restent, les nouveaux n'entrent pas.
- **Si le portail perd ses sessions** (liste qui passe d'au moins 5
  adresses à zéro d'un coup), il refuse d'envoyer l'ordre et journalise
  `table_sync_refused`.
- **Non vérifié à ce jour** : la survie de la table à un vrai rechargement
  des règles et à un redémarrage du pfSense. À contrôler lors de la bascule
  du banc.

## Prérequis par site

1. Nexus activé, compte du portail, port de l'API ouvert aux nœuds du
   cluster (voir `Coupure_connexions_Nexus.md`).
2. **Le pfSense doit joindre le portail pour son propre compte.** À l'UAC,
   il sortait avec son adresse publique et la réponse ne revenait pas. Règle
   ajoutée (Firewall → NAT → Outbound, mode hybride, en haut de liste) :
   interface de sortie vers le datacenter, source « This Firewall »,
   destination `10.29.113.20/32`, traduction vers l'adresse interne du
   pfSense. Vérification, sur le pfSense :
   ```
   curl -s -m 10 -o /dev/null -w "%{http_code}\n" "https://portal.rber.bj/health"
   ```
   Attendu : `200`.

## Bascule d'un campus

1. Obtenir le lien du campus (il contient un jeton : le transmettre en
   privé) :
   ```bash
   kubectl -n captive-portal exec deploy/portal -- python -c \
     "from app.main import settings, tables_token; print(f'{settings.public_base_url}/internal/tables/uac.txt?k={tables_token()}')"
   ```
2. Sur le pfSense, noter les règles (filtrage et NAT) qui utilisent l'alias
   du portail, puis remplacer l'alias par un alias **du même nom**, de type
   URL Table (IPs), avec ce lien et une fréquence de 1 jour. Vérifier que
   les règles pointent toujours sur lui.
3. Dans `routing.json` (ConfigMap `campus-routing`), pour le campus :
   `"access_mode": "urltable"`.
4. Contrôle : une connexion, puis
   ```bash
   kubectl -n captive-portal logs deploy/portal --since=5m | grep '"authorize"'
   ```
   La ligne doit porter `"mode": "urltable"`.

## Retour arrière

1. `routing.json` : retirer `access_mode` (ou le remettre à `"alias"`).
2. Sur le pfSense : remettre l'alias en type Host(s), vide.
3. Les utilisateurs se reconnectent par le portail.

## Journal

| Ligne | Sens |
|---|---|
| `"event": "authorize", "mode": "urltable"` | session ouverte, liste rechargée |
| `"event": "revoke", "mode": "urltable"` | session fermée, liste rechargée |
| `"event": "reconcile", "mode": "urltable", "resynced": true` | la table différait de la référence et a été rechargée |
| `"event": "table_sync_refused"` | liste soudain vide : ordre non envoyé |
