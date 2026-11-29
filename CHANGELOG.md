# Journal des modifications

## [1.0.0-foundation] — 2026-11-29

### Ajouté
- Solution `Upline.Security.sln` : 30 projets source et 7 projets de tests, .NET 10 / C# 14, versions NuGet centralisées.
- Contrats C# : santé des modules (`ISecurityModule`, `ModuleHealth`), détection (`IDetectionEngine`, `DetectionResult`, `ScanContext`), scanner (`IScanService`), quarantaine (`IQuarantineService`), mises à jour (`IUpdateService`), configuration (`IConfigurationService`).
- Base SQLite (EF Core 10) : 24 tables, migration `InitialFoundation`, contraintes et index, dates UTC, SHA-256 normalisé.
- Service Windows `UPLINE SECURITY Agent` : création des répertoires ProgramData avec ACL, migration automatique, supervision des modules, journal d'activité, arrêt propre.
- Named Pipe sécurisé : trames bornées, ACL, refus réseau, première instance exclusive, identité Windows, autorisation par niveau, audit, notifications.
- Interface WPF : tableau de bord, protection, centre des menaces, quarantaine, historique (recherche, filtre, pagination), paramètres (FR/EN), à propos, pages « prévu » pour les fonctions des versions suivantes.
- Scripts d'installation et de désinstallation du service et de l'interface ; pipeline CI Windows (installation réelle du service + captures) et Linux.

### Limitations connues
- Aucune analyse antivirus ni protection : moteurs prévus en V2.0+ (affiché comme tel).
- Les messages techniques renvoyés par le service sont en français uniquement.
- Une notification émise pendant les premières millisecondes d'une connexion peut ne pas être reçue (le client recharge l'état à la connexion).
