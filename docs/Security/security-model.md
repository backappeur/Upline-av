# Modèle de sécurité (V1.0)

## Séparation des privilèges

| Composant | Contexte | Accès |
|---|---|---|
| Service `UplineSecurityAgent` | LocalSystem, SID de service | ProgramData (données), Named Pipe serveur |
| Interface `Upline.Security.Desktop` | Utilisateur, `asInvoker` | Named Pipe client uniquement ; préférences dans `%LocalAppData%` |

L'interface ne lit jamais la base SQLite, les journaux ou la quarantaine directement.

## Named Pipe

- **ACL** (`NamedPipeServerStreamAcl`) : héritage coupé ; SYSTEM et Administrateurs : contrôle total ; Utilisateurs authentifiés : lecture/écriture (pas de création d'instance) ; **NETWORK : refusé** (aucun accès distant).
- **Anti-usurpation côté serveur** : la première instance utilise `FirstPipeInstance` ; si un autre processus a déjà créé le nom, le service refuse de démarrer.
- **Anti-usurpation côté client** : l'interface vérifie que le processus serveur s'exécute en **session 0** (services). Un utilisateur standard ne peut pas y lancer de processus.
- **Identité du client** : le service obtient le PID du client auprès du noyau (`GetNamedPipeClientProcessId`) puis lit le jeton de ce processus (nom, SID, appartenance au groupe Administrateurs avec jeton élevé). Il n'usurpe jamais l'identité du client (aucun `ImpersonateNamedPipeClient`), et le client se connecte en outre au niveau `Identification`. Un processus impossible à interroger est traité comme anonyme, sans aucun droit. Le PID du client est enregistré dans l'audit.
- **Autorisation** : Lecture et Opération → client authentifié ; Administration → administrateur avec jeton élevé (UAC). Un administrateur non élevé est traité comme utilisateur standard.
- **Validation** : version de protocole, `RequestId`, nom d'opération (liste blanche, 64 caractères max), taille de la charge (64 Ko), désérialisation stricte, validation métier (`ScanRequest.Validate`, `LogsQueryRequest.Validate`, `PathValidator`).
- **Robustesse** : trame > 1 Mio, JSON invalide ou message non-requête → connexion fermée, service intact. Exception d'un gestionnaire → `INTERNAL_ERROR` sans détail, journalisée.
- **Audit** : toute opération non-lecture, tout refus et tout échec est écrit dans `AuditLogs`.

## Données

- Répertoires ProgramData créés par le service avec ACL : SYSTEM + Administrateurs uniquement, héritage coupé, propriétaire Administrateurs.
- Program Files : SYSTEM + Administrateurs en contrôle total, Utilisateurs en lecture/exécution (script d'installation).
- Requêtes SQL paramétrées (EF Core) ; la recherche échappe `%`, `_` et `\` (testé).
- Chemins clients : absolus, locaux, sans `..`, sans UNC ni préfixe de périphérique, sans flux NTFS alternatifs, sans caractères de contrôle ni noms réservés.

## Ce qui n'est pas fait (volontairement)

- Aucune furtivité, évasion, injection ou désactivation de Microsoft Defender ou de Windows Security Center.
- Aucun pilote noyau. Une éventuelle protection temps réel en mode utilisateur sera documentée comme telle.

## Limites connues de la V1.0

- Binaires non signés (signature Authenticode prévue, voir `infrastructure/Signing`).
- Pas encore de protection anti-altération du service (Protected Process Light nécessite un pilote ELAM signé par Microsoft : hors périmètre CORE).
