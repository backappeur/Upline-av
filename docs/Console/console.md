# Console d'administration (V5.0)

La console d'administration UPLINE SECURITY centralise l'état d'un parc de postes protégés : état de protection,
menaces, quarantaine, versions des bases, politiques et commandes à distance. Elle se compose de :

- **`Upline.Security.Console`** (`src/Console/Upline.Security.Console.Server`) : serveur HTTPS ASP.NET Core
  (service Windows `UplineSecurityConsole` ou mode console), base SQLite (EF Core + migrations), interface web
  d'administration (FR/EN) servie par le même processus ;
- **le module de gestion de l'agent** (`src/Agent/Upline.Security.Agent.Management`) : inscrit le poste, envoie
  périodiquement son état et exécute les politiques et commandes reçues.

## Ce que la console fait réellement

| Domaine | Détail |
|---|---|
| Tableau de bord | Postes inscrits, en ligne / hors ligne, temps réel actif, bases à jour, menaces des 7 derniers jours, détections sur 14 jours, postes à traiter, points d'attention, versions des signatures et de l'agent. |
| Postes | Liste filtrable (état, groupe, recherche), sélection multiple et commandes groupées, détail par poste (informations, menaces, quarantaine, commandes, configuration appliquée), changement de groupe, révocation. |
| État d'un poste | Calculé côté console à partir du dernier rapport : hors ligne (3 battements manqués), menace non traitée, temps réel inactif, bases de plus de 7 jours, politique en échec, jamais analysé, moteur en défaut. Un poste n'est « Protégé » que si aucune de ces alertes n'est présente. |
| Menaces | Vue consolidée de toutes les détections remontées, avec l'action prise par le poste. |
| Commandes | Liste fermée : analyse rapide, analyse complète, annulation d'analyse, recherche et installation des mises à jour, restauration et suppression d'un élément en quarantaine. Expiration après 24 h, annulation tant qu'elles ne sont pas remises, résultat détaillé. |
| Politiques | Analyse planifiée (type, jour, heure) et mises à jour (automatiques, intervalle, source). Chaque modification crée une révision ; les postes appliquent la nouvelle révision au rapport suivant et renvoient le résultat de chaque réglage. |
| Groupes | Chaque groupe porte une politique ; nouveaux postes affectés au groupe du jeton d'inscription. |
| Inscription | Jetons d'inscription (validité, nombre d'utilisations, groupe) affichés une seule fois, avec l'extrait `appsettings.json` à copier sur le poste. Révocation. |
| Comptes | Rôles Administrateur et Lecture seule, désactivation, mot de passe provisoire à changer à la première connexion. |
| Journal d'audit | Toutes les actions des administrateurs et les événements des postes (inscription, révocation). |

Le poste reste maître de sa protection : la console ne peut demander que des opérations déjà présentes dans la
liste blanche du Named Pipe (voir [ipc-protocol.md](../Contracts/ipc-protocol.md)). Il n'existe aucune commande
d'exécution de programme, de script ou de PowerShell, et une restauration demandée par la console ne force jamais
la restauration d'un fichier toujours détecté. La console ne touche jamais à Microsoft Defender.

## Protocole agent → console

Toutes les connexions sont initiées par l'agent, en HTTPS (HTTP n'est accepté que vers la machine locale, pour le
développement). Les corps sont en JSON (`ManagementJson.Options`), limités à 512 Ko.

| Étape | Requête | Réponse |
|---|---|---|
| Inscription | `POST /api/agent/v1/enroll` : `EnrollRequest` (jeton, nom, système, version de l'agent) | `EnrollResponse` : identifiant du poste et **secret de 256 bits** ; la console n'en conserve que le SHA-256. |
| Rapport | `POST /api/agent/v1/report`, en-têtes `X-Upline-Device` + `Authorization: Bearer <secret>` : `DeviceReport` (santé, protection, moteurs, bases, 50 dernières menaces, 100 éléments en quarantaine, planification, mises à jour, résultat de la politique) | `ReportResponse` : battement (15 à 3600 s), politique si sa révision diffère de celle appliquée, commandes en attente (20 max), drapeau de révocation. |
| Résultat | `POST /api/agent/v1/commands/{id}/result` : `CommandResultRequest` | `204` |

- Poste révoqué (`410 Gone`) ou secret refusé (`401`/`403`) : l'agent passe à l'état « Refusé », le journalise et
  ne réessaie qu'une heure plus tard. Pour réintégrer un poste révoqué : supprimer `Config\management.dat` sur le poste, renseigner un
  nouveau jeton et redémarrer le service.
- Indisponibilité : nouvelle tentative avec attente croissante jusqu'à 15 min.
- Épinglage optionnel du certificat du serveur (`ServerCertificateSha256`), utile avec un certificat auto-signé.
- Côté agent, le secret est stocké dans `Config\management.dat`, protégé par DPAPI (LocalMachine).
- Chaque commande et chaque réglage de politique passe par le `RequestDispatcher` local avec l'identité
  `console:<nom de la console>` et apparaît dans le journal d'activité du poste.
- L'interface du poste peut lire l'état de la liaison par l'opération `management.get`.

## Sécurité de la console

- Mots de passe PBKDF2-SHA256 (210 000 itérations), 12 caractères minimum et 3 familles de caractères ;
  verrouillage 15 min après 5 échecs.
- Session par cookie `HttpOnly`, `SameSite=Strict` (`Secure` en HTTPS), durée 60 min glissante, invalidée dès qu'un compte
  est désactivé ou change de mot de passe ; en-tête anti-CSRF `X-Upline-Request` obligatoire sur l'API.
- Politique de sécurité du contenu stricte (aucun script ni style en ligne, aucune ressource externe), en-têtes
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- Limitation de débit par adresse : connexion 10/min, inscription 30/min, rapports 600/min.
- Clés de protection des cookies dans `DataRoot\Keys`, chiffrées par DPAPI ; dossier de données réservé à SYSTEM et
  aux Administrateurs.
- Jetons d'inscription et secrets des postes : seuls leurs SHA-256 sont stockés.

## Installation

1. Publier : `dotnet publish src/Console/Upline.Security.Console.Server -c Release -r win-x64 -o C:\Program Files\UPLINE DIGITAL\UPLINE SECURITY Console`.
2. Configurer le certificat HTTPS dans `appsettings.json` (section `Kestrel:Endpoints:Https`), par exemple :
   ```json
   "Https": { "Url": "https://*:8443", "Certificate": { "Subject": "console.exemple.local", "Store": "My", "Location": "LocalMachine" } }
   ```
3. Créer le service :
   `sc.exe create UplineSecurityConsole binPath= "\"C:\Program Files\UPLINE DIGITAL\UPLINE SECURITY Console\Upline.Security.Console.exe\"" start= delayed-auto`
4. Au premier démarrage, la base est créée dans `%ProgramData%\UPLINE DIGITAL\UPLINE SECURITY Console`
   (modifiable par `Upline:Console:DataRoot`), avec le groupe « Postes de travail » et le compte `admin`. Son mot de
   passe provisoire est écrit dans `initial-admin-password.txt` (à supprimer après la première connexion, qui impose
   un nouveau mot de passe).
5. Mot de passe oublié : `Upline.Security.Console.exe reset-password <compte>` (en administrateur).

Réglages (`Upline:Console`) : `ConsoleName`, `DataRoot`, `HeartbeatSeconds` (60), `OfflineAfterHeartbeats` (3),
`CommandLifetimeHours` (24), `SignatureMaxAgeDays` (7), `SessionMinutes` (60), `RetentionDays` (180, purge des
commandes, menaces et entrées d'audit plus anciennes).

## Inscrire un poste

1. Dans la console, page « Inscription des postes », créer un jeton (groupe, validité, nombre d'utilisations).
2. Sur le poste, compléter la section `Upline:Agent:Management` de `appsettings.json` du service :
   ```json
   "Management": {
     "ServerUrl": "https://console.exemple.local:8443",
     "EnrollmentToken": "UPL-…",
     "ServerCertificateSha256": "",
     "DeviceName": ""
   }
   ```
3. Redémarrer le service `UplineSecurityAgent`. Le poste apparaît dans la console après son premier rapport ; le jeton
   n'est plus utilisé ensuite et peut être retiré du fichier.

Sans `ServerUrl`, le module de gestion reste inactif et l'agent fonctionne seul, comme avant.

## Démonstration et tests

- `tests/Upline.Security.Tests.Console` : 7 tests de bout en bout qui démarrent une vraie console et un vrai agent
  (inscription, politique, menace EICAR et suppression en quarantaine à distance, révocation, jetons, sécurité de
  l'API, comptes désactivés).
- `src/Tools/Upline.Security.Console.Demo` : lance une console et six agents réels sur des données d'exemple
  (`dotnet run --project src/Tools/Upline.Security.Console.Demo -- <dossier> <port> samples/update-feed src/Console/Upline.Security.Console.Server/wwwroot`),
  compte `admin` / `Demo-Console-2026!`.

## Limitations connues

- Le contrôle par licence (fonction `CentralManagement`, éditions BUSINESS et supérieures) sera branché après la
  fusion du module Licences et éditions.
- Pas encore de déploiement à distance de l'agent : l'installation sur le poste reste manuelle ou par GPO/outil tiers.
- Une seule console par poste ; pas de haute disponibilité (SQLite).
- Tant que la protection en temps réel (V3.0) n'est pas fusionnée, les postes V2.1 sont signalés « Temps réel inactif ».
