# UPLINE SECURITY

**Plus clair, plus rapide, plus sûr.** — Antivirus et plateforme de protection des endpoints Windows, édité par **UPLINE DIGITAL**.

> **État actuel : V1.0 Foundation.** Cette version pose les fondations techniques : service Windows,
> base SQLite, communication sécurisée par Named Pipe, interface WPF et tests. **Elle n'analyse aucun fichier
> et n'offre encore aucune protection antivirus** : le moteur de détection arrive en V2.0, la protection
> temps réel en V3.0. L'interface l'indique clairement. Gardez Microsoft Defender activé.

## Ce que fait la V1.0

| Domaine | Statut | Détail |
|---|---|---|
| Service Windows autonome | ✅ Implémenté | `Upline.Security.Agent.exe`, LocalSystem, démarrage automatique différé, redémarrage en cas d'échec ; fonctionne sans interface. |
| Base SQLite + migrations EF Core | ✅ Implémenté | 24 tables, créées automatiquement au démarrage, contraintes d'intégrité (SHA-256, scores, clés étrangères). |
| Named Pipe sécurisé | ✅ Implémenté | ACL restrictive, accès réseau refusé, identité Windows du client, liste blanche de 13 opérations, audit. |
| Journalisation | ✅ Implémenté | Serilog (fichiers journaliers), Windows Event Log (avertissements et erreurs), table `ActivityLogs`, audit `AuditLogs`. |
| Supervision des modules | ✅ Implémenté | 20 modules déclarés ; état réel persistant (`EngineStates`), notification `EngineHealthChanged`. |
| Interface WPF (FR/EN) | ✅ Implémenté | 12 pages, données réelles du service, animations, reconnexion automatique. |
| Tests | ✅ 149 tests | Unitaires, intégration (agent réel + pipe réel), sécurité, performance, détection, scanner, compatibilité. |
| Moteur antivirus, scanner, quarantaine | ⏳ V2.0 | Contrats prêts ; les modules se déclarent « Non disponible ». |
| Protection temps réel | ⏳ V3.0 | |
| Anti-ransomware, AMSI, Security Center | ⏳ V4.0 | |

## Démarrage rapide (développeur)

Prérequis : **SDK .NET 10** (10.0.100 ou supérieur), Windows 10/11 x64 pour exécuter l'interface et le service.
Visual Studio 2026 (ou 2022 17.14+) ouvre `Upline.Security.sln`.

```powershell
dotnet build Upline.Security.sln -c Release
dotnet test --solution Upline.Security.sln -c Release

# Agent en mode console (développement), puis l'interface :
dotnet run --project src/Agent/Upline.Security.Agent.Service
$env:UPLINE_ALLOW_CONSOLE_AGENT = "1"   # accepte un agent hors session de service (développement uniquement)
dotnet run --project src/Desktop/Upline.Security.Desktop
```

Installation comme vrai service Windows : voir [docs/Installation/installation.md](docs/Installation/installation.md).

## Structure

```
src/
  Desktop/     Upline.Security.Desktop            Interface WPF (MVVM)
  Agent/       Agent.Service / Core / Communication / Configuration
  Detection/   Contracts / Core / Signatures / Yara / Heuristics / Scoring
  Scanning/    Scanner.Core / FileSystem / Scheduler
  Protection/  Realtime / Ransomware / Quarantine
  Platform/    Windows / Events / AMSI / SecurityCenter
  Data/        Data.Models / Data.Local (EF Core + migrations) / Data.Repositories
  Updates/     Updates.Core / Updates.Verification
  Shared/      Common / Contracts / Cryptography / Localization
tests/         7 projets de tests (xUnit v3)
installer/     Scripts d'installation / désinstallation (service et interface)
infrastructure/Build, Database, Signing, TestEnvironment
docs/          Architecture, base de données, contrats, sécurité, installation, compatibilité, guide
```

## Documentation

- [Architecture](docs/Architecture/architecture.md)
- [Base de données](docs/Database/schema.md)
- [Protocole Named Pipe et contrats](docs/Contracts/ipc-protocol.md)
- [Modèle de sécurité](docs/Security/security-model.md)
- [Installation et désinstallation](docs/Installation/installation.md)
- [Compatibilité](docs/Compatibility/compatibility.md)
- [Guide utilisateur](docs/UserGuide/guide-utilisateur.md)
- [Journal des modifications](CHANGELOG.md) · [Licences tierces](LICENSES.md)

© 2026 UPLINE DIGITAL. Tous droits réservés.
