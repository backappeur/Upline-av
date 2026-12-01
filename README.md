# UPLINE SECURITY

**Plus clair, plus rapide, plus sûr.** — Antivirus et plateforme de protection des endpoints Windows, édité par **UPLINE DIGITAL**.

> **État actuel : V2.1 Signed Updates.** Le moteur antivirus analyse réellement les fichiers **à la demande
> et selon la planification** (signatures, SHA-256, YARA, heuristique), isole les menaces confirmées dans une
> quarantaine chiffrée et produit des rapports. Sa base de signatures et ses règles YARA se mettent à jour par un
> pipeline vérifié (manifeste signé, SHA-256, autocontrôle, retour arrière automatique). **Il n'y a pas encore de protection permanente en temps réel**
> (V3.0) : l'interface l'indique clairement. Gardez Microsoft Defender activé.

## État des fonctionnalités

| Domaine | Statut | Détail |
|---|---|---|
| Service Windows autonome | ✅ V1.0 | `Upline.Security.Agent.exe`, LocalSystem, démarrage automatique différé, redémarrage en cas d'échec ; fonctionne sans interface. |
| Base SQLite + migrations EF Core | ✅ V1.0 / V2.0 | 24 tables, migrations `InitialFoundation` et `V2AntivirusEngine`, contraintes d'intégrité. |
| Named Pipe sécurisé | ✅ V1.0 / V2.0 | ACL restrictive, accès réseau refusé, identité Windows du client, liste blanche de 19 opérations, audit. |
| Contenus de détection signés | ✅ V2.0 | Base de signatures et règles YARA signées ECDSA P-256 ; une copie altérée est refusée et remplacée par la copie intégrée. |
| Moteurs de détection | ✅ V2.0 | SHA-256 et motifs d'octets (requis), YARA (libyara 4.1.1, Windows x64), heuristique (PE, scripts, rançongiciels), corrélation expliquée. |
| Scanner à la demande | ✅ V2.0 | Rapide, complète, personnalisée, fichier, support amovible connecté ; exclusions ; priorité basse ; annulation. |
| Quarantaine | ✅ V2.0 | Chiffrement AES-256-GCM, vérification d'intégrité, restauration contrôlée (nouvelle analyse, confirmation si toujours détecté, jamais d'écrasement), suppression définitive, historique. |
| Planification et rapports | ✅ V2.0 | Analyse quotidienne ou hebdomadaire (rapide par défaut le dimanche 12:30), historique, rapport détaillé exportable en HTML. |
| Interface WPF (FR/EN) | ✅ V2.0 | Pages Analyse, Menaces, Quarantaine, Rapports et planification fonctionnelles, animations. |
| Tests | ✅ 254 tests | Dont mises à jour signées (paquet altéré, empreinte, compatibilité, clé inconnue, manifeste expiré, retour arrière), analyses de bout en bout avec le fichier de test EICAR (reconstitué à l'exécution, aucun malware réel). |
| Mises à jour authentifiées | ✅ V2.1 | Base de signatures et règles YARA depuis un dossier (hors ligne) ou un serveur HTTPS : manifeste signé avec expiration, signature et SHA-256 de chaque paquet, compatibilité et refus des retours en arrière, installation contrôlée, autocontrôle EICAR en mémoire, retour arrière automatique, historique, mode automatique. Mises à jour de l'agent et des moteurs : listées, jamais installées (installateur signé à venir). Voir [docs/Updates](docs/Updates/update-feed.md). |
| Console d'administration | ✅ V5.0 | Serveur HTTPS + interface web (FR/EN) : état du parc, postes, menaces, quarantaine, versions, politiques par groupe avec révisions, commandes à distance (liste fermée), jetons d'inscription, comptes Administrateur / Lecture seule, audit. Connexions toujours initiées par l'agent. Voir [docs/Console](docs/Console/console.md). |
| Protection temps réel | ⏳ V3.0 | |
| Anti-ransomware, AMSI, Security Center, analyse auto. des supports USB | ⏳ V4.0 | |

### Règles de détection appliquées
- Un fichier n'est déclaré **sain** que si tous les moteurs requis ont terminé ; sinon il est « non concluant » ou « non analysé », jamais sain.
- L'heuristique ne produit que des **soupçons** (indices), jamais une détection confirmée ; aucun soupçon n'est isolé ni supprimé automatiquement.
- Seules les détections confirmées sont mises en quarantaine automatiquement (désactivable) ; rien n'est jamais supprimé automatiquement.
- Le produit ne modifie jamais Microsoft Defender ni le Centre de sécurité Windows.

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
  Console/     Console.Server (API, base, interface web d'administration)
  Tools/       PackageSigner, Console.Demo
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
- [Console d'administration](docs/Console/console.md)
- [Installation et désinstallation](docs/Installation/installation.md)
- [Compatibilité](docs/Compatibility/compatibility.md)
- [Guide utilisateur](docs/UserGuide/guide-utilisateur.md)
- [Journal des modifications](CHANGELOG.md) · [Licences tierces](LICENSES.md)

© 2026 UPLINE DIGITAL. Tous droits réservés.
