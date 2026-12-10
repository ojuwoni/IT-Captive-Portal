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
configuré pour le campus, il envoie deux ordres à l'API Nexus :

1. supprimer les connexions **depuis** l'adresse (`srcip=<ip>`, `dstip=0.0.0.0/0`) ;
2. supprimer les connexions **vers** l'adresse (`srcip=0.0.0.0/0`, `dstip=<ip>`).

À la déconnexion d'un utilisateur, la page « Vous êtes déconnecté »
s'affiche d'abord ; la coupure part juste après, en arrière-plan.

### Pourquoi cette forme (banc UAC, 9 et 10/12)

| Forme essayée | Résultat |
|---|---|
| Source + destination | Coupe en 6 s ; ne touche pas les voisins (ordre pour `.2`, `.25` et `.28` intacts) |
| Filtre texte `filter_str=<ip>` | Coupe, mais cherche un texte : `10.24.127.2` attrape `10.24.127.25` |
| Filtre `<ip>:` | Refusé : « invalid filter » |
| Source seule | Refusé : « dstip not specified » |

Le portail ne lit plus la table d'états avant de couper : la liste du
pfSense a plusieurs minutes de retard et sa lecture coûte 3 à 15 s.

Test automatique, depuis un poste du WiFi de test : `test_coupure_auto.py`.

### Lignes de journal

| Ligne | Sens |
|---|---|
| `"event": "revoke"` | adresse retirée de l'alias, session oubliée |
| `"event": "connections_cut", "via": "nexus"` | les deux ordres ont été acceptés par le pfSense |
| `"event": "kill_states_error"` | l'ordre n'a pas pu partir ou a été refusé ; le retrait de l'alias reste fait |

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
