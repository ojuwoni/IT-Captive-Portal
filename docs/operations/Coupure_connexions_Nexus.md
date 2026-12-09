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
4. il envoie l'ordre de suppression, **même si la lecture est vide**.

À la déconnexion d'un utilisateur, la page « Vous êtes déconnecté »
s'affiche d'abord ; la coupure part juste après, en arrière-plan.

### La liste du pfSense est en retard (constat du 09/12)

La liste des connexions fournie par le pfSense (interface et API) met
plusieurs minutes à montrer les connexions d'un poste qui vient de se
connecter. L'ordre de suppression, lui, agit sur les connexions réelles.
Conséquences :

- pour une session récente, la lecture est vide et la coupure se fait
  quand même (validé sur le banc : tout est coupé) ;
- dans ce cas, le garde-fou du point 3 ne joue pas ;
- le nombre journalisé est celui des connexions lues, pas des connexions
  coupées.

### Lignes de journal

| Ligne | Sens |
|---|---|
| `"event": "revoke"` | adresse retirée de l'alias, session oubliée |
| `"event": "connections_cut", "counted": true, "seen_before": 12` | ordre envoyé ; 12 connexions étaient visibles avant |
| `"event": "connections_cut", "counted": false` | ordre envoyé ; la liste était vide (session récente) |
| `"event": "kill_states_error"` | l'ordre n'a pas pu partir (réseau, compte, certificat) ; le retrait de l'alias reste fait |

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
  kubectl -n captive-portal logs $p --since=10m | grep -E '"revoke"|connections_cut|kill_states'
done
```
