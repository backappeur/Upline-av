# Base de données locale (SQLite + EF Core 10)

- Fichier : `%ProgramData%\UPLINE DIGITAL\UPLINE SECURITY\Data\upline-security.db` (journal WAL).
- Création et migrations : automatiques au démarrage du service (`DatabaseInitializer.MigrateAsync`).
- Migration initiale : `src/Data/Upline.Security.Data.Local/Migrations/*_InitialFoundation.cs`.
- Clés étrangères activées (`Foreign Keys=True`), accès par `IDbContextFactory` (sûr en concurrence).

## Conventions

| Convention | Mise en œuvre |
|---|---|
| Identifiants GUID | `Entity.Id = Guid.CreateVersion7()` (ordonnés dans le temps) |
| Dates UTC | Convertisseurs globaux `UtcDateTimeConverter` : écriture convertie en UTC, lecture marquée UTC |
| SHA-256 normalisé | 64 caractères hexadécimaux minuscules, contrainte `CHECK (length = 64 AND NOT GLOB '*[^0-9a-f]*')` |
| Tailles | `long` (Int64), contraintes `>= 0` |
| Statuts contrôlés | Énumérations stockées en texte (32 caractères max) |
| Pas de contenu de fichier | Seules les métadonnées (chemin, empreinte, taille, verdict) sont stockées |
| Transactions | Écriture d'un paramètre + audit dans une transaction (`SettingsRepository.UpsertAsync`) |

## Tables (24)

| Domaine | Table | Contenu | Index / contraintes principales |
|---|---|---|---|
| Configuration | AppSettings | Paramètres clé/valeur validés | `Key` unique |
| | ProtectionSettings | Activation par composant | `Component` unique |
| | ScanSettings | Paramètres par type d'analyse | `ScanType` unique, CPU 1–100 % |
| | Exclusions | Chemins, extensions, processus, empreintes exclus | (`Kind`,`Scope`,`Value`) unique |
| | ScheduledTasks | Analyses / mises à jour planifiées | `Name` unique, (`IsEnabled`,`NextRunAt`) |
| Analyses | ScanJobs | Une analyse | `CreatedAt`, `Status`, compteurs ≥ 0 |
| | ScanTargets | Cibles d'une analyse | FK cascade vers ScanJobs |
| | ScanResults | Résultat consolidé (1:1) | `ScanJobId` unique |
| | ScannedFiles | Métadonnées par fichier | `ScanJobId`, `Sha256` |
| Détection | ThreatEvents | Menaces détectées | `DetectedAt`, `Sha256`, `Status`, confiance 0–1 |
| | DetectionEngineResults | Verdict de chaque moteur | (`ScannedFileId`,`EngineId`) unique |
| | ThreatDefinitions | Référentiel de menaces | `Name` unique |
| Quarantaine | QuarantineItems | Fichiers isolés (métadonnées) | `StoredFileName` unique, `Status` |
| | QuarantineActions | Historique des opérations | FK **Restrict** : l'historique ne peut pas disparaître |
| Moteurs | EngineStates | Dernier état de chaque module | `ModuleId` unique |
| | SignatureVersions | Bases de signatures installées | `Version` unique |
| | YaraRuleSets | Jeux de règles YARA | (`Name`,`Version`) unique |
| | EngineErrors | Erreurs des modules | (`ModuleId`,`OccurredAt`) |
| Mises à jour | UpdatePackages | Paquets reçus | (`PackageId`,`Version`) unique |
| | UpdateHistory | Installations et rollbacks | FK Restrict |
| | UpdateVerification | Étapes de vérification | (`UpdatePackageId`,`Step`) |
| Journalisation | ActivityLogs | Journal d'activité affiché dans l'interface | `Timestamp`, (`Category`,`Timestamp`) |
| | SecurityEvents | Événements de sécurité | `Timestamp` |
| | AuditLogs | Audit des requêtes Named Pipe | `Timestamp`, (`Actor`,`Timestamp`) |

## Créer une nouvelle migration

```powershell
dotnet tool restore
dotnet ef migrations add <Nom> --project src/Data/Upline.Security.Data.Local --startup-project src/Data/Upline.Security.Data.Local
```

Le test `Model_has_no_changes_missing_from_migrations` échoue si le modèle évolue sans migration.
