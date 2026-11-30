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
| `threats.list` | Lecture | `PageRequest` | `PagedResult<ThreatSummaryDto>` (+ `ActionTaken`, `Source` : `Scan` ou `Realtime`) | ✅ |
| `quarantine.list` | Lecture | — | `QuarantineItem[]` | ✅ |
| `scan.progress` | Lecture | `ScanIdRequest` | `ScanProgress` | ✅ |
| `scans.list` | Lecture | `PageRequest` | `PagedResult<ScanHistoryItemDto>` | ✅ V2.0 |
| `scans.report` | Lecture | `ScanIdRequest` | `ScanReportDto` (500 fichiers notables max) | ✅ V2.0 |
| `schedule.get` | Lecture | — | `ScheduledScanDto[]` | ✅ V2.0 |
| `scan.start` | Opération | `ScanRequest` | `ScanProgress` (une analyse à la fois) | ✅ V2.0 |
| `scan.cancel` | Opération | `ScanIdRequest` | — | ✅ V2.0 |
| `updates.get` | Lecture | — | `UpdateOverviewDto` (versions, réglages, offres, historique) | ✅ V2.1 |
| `updates.check` | Opération | — | `UpdateCheckResult` (manifeste signé vérifié) | ✅ V2.1 |
| `quarantine.restore` | Administration | `QuarantineItemRequest(ItemId, Force)` | `QuarantineOperationResult` (`RequiresConfirmation` si toujours détecté) | ✅ V2.0 |
| `quarantine.delete` | Administration | `QuarantineItemRequest` | `QuarantineOperationResult` | ✅ V2.0 |
| `schedule.update` | Administration | `ScheduledScanUpdateRequest` | `ScheduledScanDto` | ✅ V2.0 |
| `protection.update` | Administration | `ProtectionUpdateRequest` | `RealtimeStatusDto` (temps réel) ; `FEATURE_NOT_AVAILABLE` pour les autres composants | ✅ V3.0 (temps réel) / ⏳ V4.0 |
| `realtime.get` | Lecture | — | `RealtimeStatusDto` (état, dossiers, exécutions, compteurs, détections récentes) | ✅ V3.0 |
| `realtime.configure` | Administration | `RealtimeSettingsDto(Enabled, AutoQuarantine, TerminateProcesses, ScanAllFiles, ExtraPaths)` | `RealtimeStatusDto` | ✅ V3.0 |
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
