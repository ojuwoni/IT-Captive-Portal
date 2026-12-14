# Bascule en production de l'UAC

**Version 1.0 du 14/12/2026 — projet, à compléter avec l'équipe réseau.**
Les points marqués **[À CONFIRMER]** reposent sur des informations que
seul l'administrateur réseau de l'UAC détient.

## Situation de départ

- Le réseau WiFi des étudiants de l'UAC est ouvert, sans authentification,
  depuis la panne du portail intégré au pfSense (limite de 1 500
  utilisateurs). Plus de 5 000 appareils y ont été vus ; le besoin normal
  est de 4 000.
- Le nouveau portail est validé sur le WiFi de test `RBER-TEST`
  (interface `LAN` du pfSense), en mode liste distante.
- Les étudiants sont sur l'interface `LAN1`. **[À CONFIRMER]** : plages
  exactes, présence d'un routeur entre eux et le pfSense, règle qui ouvre
  aujourd'hui le réseau.

## Conditions préalables

Ne pas commencer tant qu'une case reste vide.

| # | Condition | Fait |
|---|---|---|
| 1 | RBER Connect tient 200 authentifications par minute (`test_charge_rberconnect.py`) | ☐ |
| 2 | Plages et interface des étudiants décrites ; `routing.json` les couvre | ☐ |
| 3 | Administration du pfSense fermée depuis le WiFi et Internet | ☐ |
| 4 | Retour arrière (§ 5) essayé une fois sur le banc | ☐ |
| 5 | Redémarrage du pfSense essayé avec un utilisateur connecté | ☐ |
| 6 | Mot de passe de `portal-api-user` et clé d'API renouvelés | ☐ |
| 7 | Message aux étudiants et consigne au support prêts (§ 6) | ☐ |
| 8 | Durée des baux DHCP supérieure à 8 h, ou durée de session abaissée | ☐ |

## 1. Palier 1 — 50 volontaires (aucun changement en production)

Sur le WiFi de test, qui fonctionne déjà. On donne son nom et sa clé à
50 volontaires équipés d'appareils variés (Android, iPhone, Windows, Mac).

Durée : une semaine. Contrôles quotidiens au § 4.

Critères de passage : aucun blocage non expliqué ; tous les types
d'appareils ouvrent la page du portail seuls ; aucune erreur
`authorize_error`, `kill_states_error` ou `table_sync_refused`.

## 2. Palier 2 — 500 utilisateurs (un bâtiment ou une faculté)

Sur l'interface des étudiants, les règles du portail sont posées mais
**limitées à une plage** : celle du bâtiment choisi. **[À CONFIRMER]** :
existence d'une plage par bâtiment. Sinon, prévoir un WiFi dédié.

1. L'administrateur réseau crée, sur `LAN1`, les quatre règles et la
   redirection décrites dans `Installation_site.md` § A7, avec pour source
   la plage du bâtiment au lieu de tout le réseau.
2. Vérifier que `routing.json` déclare `"presence": "none"` si un routeur
   sépare ces étudiants du pfSense.
3. Activer les règles un matin calme, à deux : l'administrateur réseau sur
   le pfSense, l'administrateur du cluster sur les journaux.

Durée : une semaine. Critères de passage : ceux du palier 1, plus un
temps d'ouverture stable aux heures d'arrivée et un volume d'appels au
support acceptable.

## 3. Palier 3 — tout le campus

Même opération, la source des règles étant étendue à tout le réseau des
étudiants. À faire un jour de faible affluence, jamais un lundi matin ni
un jour d'examen.

1. La veille : prévenir les étudiants (§ 6).
2. Le jour même, avant l'arrivée des étudiants : étendre les règles.
3. Rester en surveillance toute la matinée (§ 4).

## 4. Surveillance

```bash
# État du portail
curl -s https://portal.rber.bj/health

# Connexions, déconnexions et erreurs des 10 dernières minutes
for p in $(kubectl -n captive-portal get pods -o name | grep portal); do
  kubectl -n captive-portal logs $p --since=10m | grep -E '"authorize"|"revoke"|error|refused' | tail -20
done

# Dernier contrôle automatique
kubectl -n captive-portal logs $(kubectl -n captive-portal get pods -o name | grep reconciler | tail -1) | grep -E '"reconcile"|error'
```

| Signal | Lecture | Action |
|---|---|---|
| `"sessions"` et `"table_count"` égaux, `"resynced": false` | Tout concorde | Aucune |
| `"missing_added"` supérieur à 0 | La table du pfSense avait perdu des adresses | Chercher ce qui l'a vidée |
| `authorize_error` répétés | Le pfSense refuse l'ordre de rechargement | Vérifier Nexus, le compte, le port ; envisager le retour arrière |
| `table_sync_refused` | La liste du portail s'est vidée d'un coup | Ne rien relancer ; vérifier Redis |
| Charge du pfSense en hausse continue | Le pare-feu peine | Retour arrière |

## 5. Retour arrière

**Objectif : rouvrir le réseau en moins de 5 minutes.**

1. Sur le pfSense, interface des étudiants : désactiver la règle de
   blocage (règle 4) et la redirection du port 80. Apply Changes.
2. Le réseau est ouvert comme aujourd'hui. Les règles du portail restent
   en place, inactives.
3. Prévenir l'équipe du portail, qui analyse avant toute nouvelle
   tentative.

Rien n'est à faire côté cluster. Si le portail lui-même est en panne, le
pfSense garde sa dernière liste : les étudiants déjà connectés conservent
leur accès, seuls les nouveaux sont bloqués jusqu'au retour arrière.

**[À CONFIRMER]** : cette procédure suppose que le réseau est ouvert
aujourd'hui par une simple règle d'autorisation sur `LAN1`.

## 6. Communication

**Aux étudiants, la veille :**

> À partir de demain, l'accès au WiFi de l'université demande une
> connexion avec votre compte RBER Connect. En vous connectant au WiFi, une
> page s'ouvre : cliquez sur « Se connecter avec mon compte
> universitaire ». Si la page ne s'ouvre pas, ouvrez un navigateur et tapez
> `http://neverssl.com`. La connexion reste valable 8 heures.

**Au support :**

| L'étudiant dit | Réponse |
|---|---|
| « La page ne s'ouvre pas » | Ouvrir `http://neverssl.com` dans un navigateur |
| « Hors réseau campus » | Il a ouvert le portail directement : même consigne |
| « Identifiants incorrects » | Problème de compte RBER Connect, pas de WiFi |
| « Connecté mais pas d'Internet » | Relever l'heure et l'adresse IP, transmettre à l'équipe du portail |

## 7. Après la bascule

- Supprimer l'alias et les règles de test devenus inutiles.
- Désactiver le portail intégré au pfSense s'il ne l'est pas.
- Planifier les autres sites (`Installation_site.md`).
