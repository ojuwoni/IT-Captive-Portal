# Coupure des connexions à la déconnexion — API officielle Netgate Nexus

## Le problème

Quand le portail retire une adresse de l'alias, le pfSense refuse ses
nouvelles connexions mais laisse vivre celles déjà ouvertes. L'API
communautaire (pfrest) ne sait pas les couper sur un pare-feu chargé :
elle répond HTTP 500 (banc UAC, 21/11, 144 548 états).

L'API officielle Netgate Nexus, livrée avec pfSense Plus, le fait
(banc UAC, 07/12 : suppression par filtre, HTTP 200 en 1,7 s).

## Ce que fait le portail

À chaque retrait d'adresse (déconnexion, réconciliateur), si Nexus est
configuré pour le campus :

1. il se connecte à l'API Nexus (jeton gardé en mémoire jusqu'à échéance) ;
2. il lit les connexions de l'adresse ;
3. il refuse de couper si une connexion lue ne concerne pas exactement
   cette adresse ;
4. il supprime les connexions et journalise leur nombre
   (`"states_killed": N` dans la ligne `revoke`).

Un échec est journalisé (`kill_states_error`) et ne bloque pas le retrait.

## Activation pour un campus

1. **Côté pfSense** : activer Nexus ; ouvrir le port de l'API Nexus aux
   seuls nœuds du cluster (10.29.113.10 à .15), sur l'adresse INTERNE ;
   créer un compte dédié au portail (ne pas utiliser `admin`).
2. **Mot de passe** : l'ajouter au Secret `pfsense-keys`, clé
   `nexus-password-<campus>` (patch, jamais de suppression/recréation) :
   ```bash
   kubectl -n captive-portal patch secret pfsense-keys --type merge \
     -p '{"stringData":{"nexus-password-uac":"<mot de passe>"}}'
   ```
3. **Compte** : variable `NEXUS_USERNAME` du déploiement (portail et
   réconciliateur).
4. **Adresse** : dans `routing.json`, pour le campus :
   ```json
   "nexus_url": "https://10.24.112.34:18443",
   "nexus_device": "localhost"
   ```
5. **Certificat** : si le port Nexus présente un autre certificat que
   l'interface du pfSense, ajouter `<campus>-nexus.pem` au ConfigMap
   `pfsense-certs` (même procédure que `Certificat_pfSense.md`).

Tant que `nexus_url` est vide ou que le mot de passe manque, rien ne
change : pas de coupure.

## Vérification

```bash
for p in $(kubectl -n captive-portal get pods -o name | grep portal); do
  kubectl -n captive-portal logs $p --since=10m | grep -E '"revoke"|kill_states'
done
```
