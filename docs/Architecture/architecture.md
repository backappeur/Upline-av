# Architecture — UPLINE SECURITY V1.0 Foundation

## Principes

- **Le service Windows est le cœur du produit.** Il fonctionne sans interface, sous LocalSystem.
- **L'interface n'a aucun privilège.** Elle s'exécute avec les droits de l'utilisateur et ne fait que dialoguer avec le service par un Named Pipe local.
- **Rien n'est simulé.** Un module non implémenté se déclare `Unavailable` avec sa version prévue ; l'état de protection est *calculé* à partir de la santé réelle des modules (`ProtectionStateCalculator`) et ne peut pas être « Actif » tant que les moteurs requis ne sont pas sains.
- **Contrats d'abord.** Les interfaces (`IDetectionEngine`, `IScanService`, `IQuarantineService`, `IUpdateService`…) existent dès la V1.0 ; les versions suivantes ajoutent des implémentations sans modifier l'orchestration (les gestionnaires de requêtes détectent automatiquement un service enregistré).

## Couches et dépendances

```mermaid
flowchart TD
    Desktop[Desktop WPF] --> Contracts
    Desktop --> Communication[Agent.Communication]
    Desktop --> Localization
    Service[Agent.Service<br/>racine de composition] --> AgentCore[Agent.Core]
    Service --> Modules[Detection.* / Scanner.* / Protection.* / Platform.* / Updates.*]
    AgentCore --> Communication
    AgentCore --> Configuration[Agent.Configuration]
    AgentCore --> Repositories[Data.Repositories]
    Configuration --> Repositories
    Repositories --> DataLocal[Data.Local EF Core + SQLite]
    DataLocal --> DataModels[Data.Models]
    DataModels --> Contracts
    Modules --> Contracts
    Modules --> DetectionContracts[Detection.Contracts]
    Communication --> Contracts
    Contracts --> DetectionContracts
    Contracts --> Common
    DetectionContracts --> Common
    Cryptography --> Common
```

Règles vérifiées par les tests (`tests/Upline.Security.Tests.Security/ArchitectureTests.cs`) :

- aucun moteur (Detection, Scanner, Protection) ne référence WPF, EF Core, SQLite, les projets Data ou Agent ;
- les contrats ne dépendent d'aucune infrastructure ;
- aucun cycle (garanti par MSBuild, qui refuse les références circulaires).

| Projet | Cible | Rôle en V1.0 |
|---|---|---|
| Upline.Security.Common | net10.0 | Identité produit, validations (`Guard`), SHA-256 normalisé, validation de chemins, `UplinePaths`, exceptions |
| Upline.Security.Contracts | net10.0 | Contrats modules / scanner / quarantaine / mises à jour / configuration / plateforme, protocole IPC et DTO |
| Upline.Security.Cryptography | net10.0 | SHA-256 en flux à mémoire constante, comparaison en temps constant, vérification ECDSA P-256 |
| Upline.Security.Localization | net10.0 | Ressources FR/EN (`Strings.resx`, `Strings.fr.resx`), `LocalizationManager` observable |
| Upline.Security.Detection.Contracts | net10.0 | `IDetectionEngine`, `ScanContext`, `DetectionResult`, `DetectionStatus`, `ThreatSeverity` |
| Detection.Core / Signatures / Yara / Heuristics / Scoring | net10.0 | Modules déclarés, `Unavailable` (V2.0) |
| Scanner.Core / FileSystem / Scheduler | net10.0 | Modules déclarés, `Unavailable` (V2.0) |
| Protection.Realtime | net10.0 | **Réel (V3.0)** : surveillance des dossiers (FileSystemWatcher), des exécutions (WMI), file avec stabilisation, quarantaine immédiate. Voir [Protection](../Protection/temps-reel.md) |
| Protection.Ransomware / Quarantine | net10.0 | Module déclaré `Unavailable` (V4.0) / quarantaine réelle (V2.0) |
| Platform.Windows | net10.0 | **Réel** : version/édition Windows (registre), ACL des répertoires de données |
| Platform.Events / AMSI / SecurityCenter | net10.0 | Modules déclarés, `Unavailable` (V3.0 / V4.0) |
| Data.Models / Data.Local / Data.Repositories | net10.0 | Entités, `UplineDbContext` + migrations, repositories |
| Updates.Core / Updates.Verification | net10.0 | Modules déclarés, `Unavailable` (V2.0) |
| Agent.Configuration | net10.0 | `AgentOptions`, catalogue fermé des paramètres, `ConfigurationService` |
| Agent.Communication | net10.0 | Trames, serveur et client Named Pipe, identité, dispatcher, notifications |
| Agent.Core | net10.0 | Worker, supervision des modules, journal, audit, gestionnaires des 13 opérations |
| Agent.Service | net10.0 (exe) | Hôte, service Windows, Serilog, composition des modules |
| Desktop | net10.0-windows10.0.17763.0 (WinExe) | Interface WPF MVVM |

## Cycle de vie de l'agent

1. Validation de la configuration (`appsettings.json`, section `Upline:Agent`).
2. Création des répertoires `%ProgramData%\UPLINE DIGITAL\UPLINE SECURITY\{Data,Config,Quarantine,Signatures,Updates,Logs}` et application des ACL (SYSTEM + Administrateurs uniquement).
3. Création ou migration de la base SQLite (`Data\upline-security.db`, journal WAL).
4. Initialisation des modules (délai max 5 s chacun ; un échec est enregistré dans `EngineErrors`).
5. Ouverture du Named Pipe.
6. Supervision périodique (30 s par défaut, paramètre `agent.healthCheckIntervalSeconds`) : persistance dans `EngineStates`, journal et notification à chaque changement d'état.
7. À l'arrêt : notification `AgentStopped`, fermeture du pipe, arrêt des modules, journalisation.

## Évolution prévue

L'architecture accueille sans réécriture : moteurs (`IDetectionEngine` enregistrés en DI), scanner (`IScanService`), quarantaine (`IQuarantineService`), mises à jour (`IUpdateService`). Les éditions futures (gestion centralisée, cloud) ajouteront un module de communication distante à côté du Named Pipe, sans toucher aux contrats existants.
