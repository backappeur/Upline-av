# Protocole Named Pipe (version 1)

- Nom du pipe : `Upline.Security.Agent.v1` (configurable : `Upline:Agent:PipeName`).
- Trame : entier 32 bits little-endian (taille) suivi d'un JSON UTF-8. Taille max : 1 Mio. Profondeur JSON max : 32.
- Énumérations sérialisées en texte ; propriétés inconnues refusées.

## Messages

```jsonc
// Client → service
{ "kind": "request", "protocolVersion": 1, "requestId": "GUID", "operation": "health.get", "payloadJson": null }
// Service → client
{ "kind": "response", "protocolVersion": 1, "requestId": "GUID", "success": true, "errorCode": null, "message": null, "payloadJson": "{...}" }
// Service → clients (diffusion)
{ "kind": "notification", "protocolVersion": 1, "notificationId": "GUID", "eventType": "EngineHealthChanged", "occurredAt": "2026-11-29T10:00:00Z", "payloadJson": "{...}" }
```

## Opérations (liste blanche fermée)

| Opération | Niveau | Charge utile | Réponse | Statut (V2.1) |
|---|---|---|---|---|
| `health.get` | Lecture | — | `HealthReport` (+ `DetectionContent`, `ActiveScan`) | ✅ |
| `protection.get` | Lecture | — | `ProtectionState` | ✅ |
| `logs.query` | Lecture | `LogsQueryRequest` | `PagedResult<ActivityLogEntryDto>` | ✅ |
| `threats.list` | Lecture | `PageRequest` | `PagedResult<ThreatSummaryDto>` (+ `ActionTaken`) | ✅ |
| `quarantine.list` | Lecture | — | `QuarantineItem[]` | ✅ |
| `scan.progress` | Lecture | `ScanIdRequest` | `ScanProgress` | ✅ |
| `scans.list` | Lecture | `PageRequest` | `PagedResult<ScanHistoryItemDto>` | ✅ V2.0 |
| `scans.report` | Lecture | `ScanIdRequest` | `ScanReportDto` (500 fichiers notables max) | ✅ V2.0 |
| `schedule.get` | Lecture | — | `ScheduledScanDto[]` | ✅ V2.0 |
| `scan.start` | Opération | `ScanRequest` | `ScanProgress` (une analyse à la fois) | ✅ V2.0 |
| `scan.cancel` | Opération | `ScanIdRequest` | — | ✅ V2.0 |
| `updates.get` | Lecture | — | `UpdateOverviewDto` (versions, réglages, offres, historique) | ✅ V2.1 |
| `management.get` | Lecture | — | `ManagementStatusDto` (état de la liaison avec la console, poste, politique appliquée) | ✅ V5.0 |
| `updates.check` | Opération | — | `UpdateCheckResult` (manifeste signé vérifié) | ✅ V2.1 |
| `quarantine.restore` | Administration | `QuarantineItemRequest(ItemId, Force)` | `QuarantineOperationResult` (`RequiresConfirmation` si toujours détecté) | ✅ V2.0 |
| `quarantine.delete` | Administration | `QuarantineItemRequest` | `QuarantineOperationResult` | ✅ V2.0 |
| `schedule.update` | Administration | `ScheduledScanUpdateRequest` | `ScheduledScanDto` | ✅ V2.0 |
| `protection.update` | Administration | `ProtectionUpdateRequest` | — | ⏳ V3.0/V4.0 |
| `updates.apply` | Administration | `UpdateApplyRequest` | `UpdateResult` (+ détail de chaque étape du pipeline) | ✅ V2.1 |
| `updates.configure` | Administration | `UpdateSettingsDto(Source, Automatic, CheckIntervalHours)` | `UpdateSettingsDto` | ✅ V2.1 |

Il n'existe **aucune** opération d'exécution de commande, de script ou de PowerShell. Le dispatcher refuse au démarrage tout gestionnaire dont le nom n'est pas dans `OperationCatalog`.

## Codes d'erreur

`UNSUPPORTED_PROTOCOL_VERSION`, `INVALID_REQUEST`, `UNKNOWN_OPERATION`, `INVALID_PAYLOAD`, `ACCESS_DENIED`, `NOT_FOUND`, `FEATURE_NOT_AVAILABLE`, `BUSY`, `INTERNAL_ERROR` (sans détail technique ; voir les journaux du service).

## Notifications

`AgentStarted`, `AgentStopped`, `ProtectionStateChanged`, `ScanStarted`, `ScanProgressChanged`, `ScanCompleted`, `ThreatDetected`, `ThreatQuarantined`, `QuarantineRestored`, `UpdateAvailable`, `UpdateCompleted`, `EngineHealthChanged`, `ServiceError`.
En V2.0 sont émises : `AgentStopped`, `EngineHealthChanged`, `ServiceError`, `ScanStarted`, `ScanProgressChanged` (toutes les 500 ms), `ScanCompleted` (`ScanCompletedNotification`), `ThreatDetected` et `ThreatQuarantined` (`ThreatEventNotification`), `QuarantineRestored` (`QuarantineOperationResult`), et depuis la V2.1 `UpdateAvailable` (`UpdateInfo[]`) et `UpdateCompleted` (`UpdateCompletedEvent`). `AgentStarted` est journalisé, aucun client n'étant connecté au démarrage.

## Contrats C# principaux

- `ISecurityModule` : `ModuleId`, `Version`, `Category`, `PlannedRelease`, `InitializeAsync`, `GetHealthAsync`, `ShutdownAsync`.
- `IDetectionEngine` : `EngineId`, `EngineVersion`, `IsRequired`, `GetHealthAsync`, `AnalyzeAsync(ScanContext, Stream)`.
- `DetectionResult` : confiance bornée à [0;1], date UTC obligatoire, nom de menace obligatoire si `Detected`/`Suspicious`.
- `IScanService`, `IQuarantineService`, `IUpdateService`, `IConfigurationService` : voir `src/Shared/Upline.Security.Contracts`.

## Console d'administration (V5.0)

Les postes inscrits à une console d'administration ne reçoivent **aucune** connexion entrante : l'agent appelle
lui-même la console en HTTPS. Les politiques et commandes reçues sont traduites en opérations de la liste blanche
ci-dessus et passent par le même `RequestDispatcher`, avec l'identité `console:<nom du serveur>` (niveau
Administration), donc auditées localement. Le protocole complet est décrit dans
[docs/Console/console.md](../Console/console.md#protocole-agent--console).
