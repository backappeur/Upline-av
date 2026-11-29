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

| Opération | Niveau | Charge utile | Réponse | V1.0 |
|---|---|---|---|---|
| `health.get` | Lecture | — | `HealthReport` | ✅ |
| `protection.get` | Lecture | — | `ProtectionState` | ✅ |
| `logs.query` | Lecture | `LogsQueryRequest` | `PagedResult<ActivityLogEntryDto>` | ✅ |
| `threats.list` | Lecture | `PageRequest` | `PagedResult<ThreatSummaryDto>` | ✅ (données réelles, vides) |
| `quarantine.list` | Lecture | — | `QuarantineItem[]` | ✅ (données réelles, vides) |
| `scan.progress` | Lecture | `ScanIdRequest` | `ScanProgress` | ✅ (historique en base) |
| `scan.start` | Opération | `ScanRequest` | `ScanProgress` | ⏳ `FEATURE_NOT_AVAILABLE` après validation |
| `scan.cancel` | Opération | `ScanIdRequest` | — | ⏳ |
| `updates.check` | Opération | — | `UpdateInfo[]` | ⏳ |
| `quarantine.restore` | Administration | `QuarantineItemRequest` | `QuarantineOperationResult` | ⏳ |
| `quarantine.delete` | Administration | `QuarantineItemRequest` | `QuarantineOperationResult` | ⏳ |
| `protection.update` | Administration | `ProtectionUpdateRequest` | — | ⏳ |
| `updates.apply` | Administration | `UpdateApplyRequest` | `UpdateResult` | ⏳ |

Il n'existe **aucune** opération d'exécution de commande, de script ou de PowerShell. Le dispatcher refuse au démarrage tout gestionnaire dont le nom n'est pas dans `OperationCatalog`.

## Codes d'erreur

`UNSUPPORTED_PROTOCOL_VERSION`, `INVALID_REQUEST`, `UNKNOWN_OPERATION`, `INVALID_PAYLOAD`, `ACCESS_DENIED`, `NOT_FOUND`, `FEATURE_NOT_AVAILABLE`, `BUSY`, `INTERNAL_ERROR` (sans détail technique ; voir les journaux du service).

## Notifications

`AgentStarted`, `AgentStopped`, `ProtectionStateChanged`, `ScanStarted`, `ScanProgressChanged`, `ScanCompleted`, `ThreatDetected`, `ThreatQuarantined`, `QuarantineRestored`, `UpdateAvailable`, `UpdateCompleted`, `EngineHealthChanged`, `ServiceError`.
En V1.0 sont émises : `AgentStopped`, `EngineHealthChanged`, `ServiceError` (`AgentStarted` est journalisé, aucun client n'étant connecté au démarrage).

## Contrats C# principaux

- `ISecurityModule` : `ModuleId`, `Version`, `Category`, `PlannedRelease`, `InitializeAsync`, `GetHealthAsync`, `ShutdownAsync`.
- `IDetectionEngine` : `EngineId`, `EngineVersion`, `IsRequired`, `GetHealthAsync`, `AnalyzeAsync(ScanContext, Stream)`.
- `DetectionResult` : confiance bornée à [0;1], date UTC obligatoire, nom de menace obligatoire si `Detected`/`Suspicious`.
- `IScanService`, `IQuarantineService`, `IUpdateService`, `IConfigurationService` : voir `src/Shared/Upline.Security.Contracts`.
