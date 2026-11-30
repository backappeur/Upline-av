using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Contracts.Ipc.Payloads;

// ---------------------------------------------------------------- health.get

public sealed record HealthReport(
    string AgentVersion,
    string ReleaseName,
    string Edition,
    int ProtocolVersion,
    DateTime StartedAt,
    DateTime CheckedAt,
    PlatformInfo Platform,
    DatabaseHealth Database,
    IReadOnlyList<ModuleHealthDto> Modules,
    ProtectionLevel ProtectionLevel,
    string? SignaturesVersion,
    LastScanSummary? LastScan,
    int ThreatsDetectedTotal,
    IReadOnlyList<ActivityLogEntryDto> RecentActivity,
    ClientSession Client,
    DetectionContentDto? DetectionContent = null,
    ScanProgress? ActiveScan = null);

public sealed record DatabaseHealth(bool IsAvailable, string? SchemaVersion, int PendingMigrations, string Message);

public sealed record ModuleHealthDto(
    string ModuleId,
    string Version,
    ModuleCategory Category,
    ModuleStatus Status,
    DateTime CheckedAt,
    string Message,
    string? PlannedRelease);

public sealed record LastScanSummary(Guid ScanId, ScanType ScanType, ScanStatus Status, DateTime CreatedAt, DateTime? CompletedAt, long FilesScanned, int ThreatsFound);

/// <summary>Identité du client telle que vérifiée par le service.</summary>
public sealed record ClientSession(string UserName, bool IsAdministrator, bool IsVerified);

// ---------------------------------------------------------------- protection

public sealed record ProtectionState(ProtectionLevel Level, IReadOnlyList<ProtectionComponentState> Components);

public sealed record ProtectionComponentState(
    ProtectionComponent Component,
    string ModuleId,
    ModuleStatus Status,
    bool IsEnabled,
    string Message,
    string? PlannedRelease);

public sealed record ProtectionUpdateRequest(ProtectionComponent Component, bool Enabled);

// ---------------------------------------------------------------- logs.query

public sealed record LogsQueryRequest(
    DateTime? FromUtc = null,
    DateTime? ToUtc = null,
    LogCategory? Category = null,
    LogLevelKind? MinimumLevel = null,
    string? Search = null,
    int Page = 1,
    int PageSize = 50)
{
    public const int MaxPageSize = 200;
    public const int MaxSearchLength = 200;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (Page < 1)
        {
            errors.Add("La page doit être supérieure ou égale à 1.");
        }

        if (PageSize is < 1 or > MaxPageSize)
        {
            errors.Add($"La taille de page doit être comprise entre 1 et {MaxPageSize}.");
        }

        if (Search is { Length: > MaxSearchLength })
        {
            errors.Add("Le texte de recherche est trop long.");
        }

        if (FromUtc is { } from && ToUtc is { } to && from > to)
        {
            errors.Add("La date de début doit précéder la date de fin.");
        }

        if (Category is { } c && !Enum.IsDefined(c))
        {
            errors.Add("Catégorie inconnue.");
        }

        return errors;
    }
}

public sealed record ActivityLogEntryDto(
    Guid Id,
    DateTime Timestamp,
    LogLevelKind Level,
    LogCategory Category,
    string EventType,
    string Message,
    string Source);

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int TotalCount, int Page, int PageSize);

// ---------------------------------------------------------------- threats / quarantine / scan / updates

public sealed record PageRequest(int Page = 1, int PageSize = 50)
{
    public bool IsValid => Page >= 1 && PageSize is >= 1 and <= LogsQueryRequest.MaxPageSize;
}

public sealed record ThreatSummaryDto(
    Guid Id,
    DateTime DetectedAt,
    string ThreatName,
    ThreatCategory Category,
    ThreatSeverity Severity,
    DetectionStatus Status,
    string FilePath,
    double ConfidenceScore,
    string ActionTaken = "None",
    string Source = "Scan");

public sealed record ScanIdRequest(Guid ScanId);

/// <summary>Opération sur un élément de quarantaine. <c>Force</c> confirme la restauration d'un fichier toujours détecté.</summary>
public sealed record QuarantineItemRequest(Guid ItemId, bool Force = false);

public sealed record UpdateApplyRequest(Guid UpdateId);

// ---------------------------------------------------------------- notifications

public sealed record EngineHealthChangedEvent(string ModuleId, ModuleStatus PreviousStatus, ModuleStatus CurrentStatus, string Message);

public sealed record AgentLifecycleEvent(string AgentVersion, string Reason);

public sealed record ServiceErrorEvent(string ErrorCode, string Message);

// ---------------------------------------------------------------- V2.0 : rapports, planification

/// <summary>Ligne de l'historique des analyses.</summary>
public sealed record ScanHistoryItemDto(
    Guid ScanId,
    ScanType ScanType,
    ScanStatus Status,
    ScanOrigin Origin,
    string RequestedBy,
    DateTime CreatedAt,
    DateTime? StartedAt,
    DateTime? CompletedAt,
    long FilesScanned,
    int ThreatsFound,
    int ErrorsCount,
    DetectionStatus? Verdict);

/// <summary>Fichier notable d'une analyse (menace, soupçon ou fichier non analysé).</summary>
public sealed record ScanFileFindingDto(
    string FilePath,
    string? Sha256,
    long FileSize,
    DetectionStatus Verdict,
    string? ThreatName,
    ThreatSeverity Severity,
    double ConfidenceScore,
    string? ActionTaken,
    IReadOnlyList<string> Reasons);

/// <summary>Rapport détaillé d'une analyse.</summary>
public sealed record ScanReportDto(
    ScanHistoryItemDto Scan,
    IReadOnlyList<string> Targets,
    long BytesScanned,
    long DurationMs,
    string EnginesUsed,
    string? SignaturesVersion,
    string? Notes,
    IReadOnlyList<ScanFileFindingDto> Findings,
    int FindingsTotal);

public enum ScheduleFrequency
{
    Daily = 0,
    Weekly = 1,
}

/// <summary>Analyse planifiée (heure locale du poste).</summary>
public sealed record ScheduledScanDto(
    Guid Id,
    string Name,
    ScanType ScanType,
    ScheduleFrequency Frequency,
    DayOfWeek? Day,
    string Time,
    bool IsEnabled,
    DateTime? NextRunAt,
    DateTime? LastRunAt);

/// <summary>Modification d'une planification (administrateur). <c>Time</c> au format HH:mm.</summary>
public sealed record ScheduledScanUpdateRequest(Guid Id, ScheduleFrequency Frequency, DayOfWeek? Day, string Time, bool IsEnabled, ScanType ScanType = ScanType.Quick)
{
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!Enum.IsDefined(Frequency))
        {
            errors.Add("Fréquence inconnue.");
        }

        if (Frequency == ScheduleFrequency.Weekly && (Day is null || !Enum.IsDefined(Day.Value)))
        {
            errors.Add("Le jour est requis pour une planification hebdomadaire.");
        }

        if (!TimeOnly.TryParseExact(Time, "HH:mm", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _))
        {
            errors.Add("Heure invalide (format HH:mm attendu).");
        }

        if (ScanType is not (ScanType.Quick or ScanType.Full))
        {
            errors.Add("Seules les analyses rapide et complète peuvent être planifiées.");
        }

        return errors;
    }
}

/// <summary>Bases et règles de détection installées.</summary>
public sealed record DetectionContentDto(string? SignaturesVersion, int SignatureCount, DateTime? SignaturesPublishedAt, string? YaraRulesVersion, int YaraRuleCount);

/// <summary>
/// Notification de menace (événement ThreatDetected / ThreatQuarantined). <c>Source</c> vaut « Scan »
/// ou « Realtime » ; pour le temps réel, <c>ScanId</c> est vide et <c>Trigger</c> indique l'événement.
/// </summary>
public sealed record ThreatEventNotification(
    Guid ScanId,
    Guid ThreatId,
    string FilePath,
    string ThreatName,
    DetectionStatus Status,
    ThreatSeverity Severity,
    double ConfidenceScore,
    bool Quarantined,
    Guid? QuarantineItemId,
    string Source = "Scan",
    RealtimeTrigger? Trigger = null);

/// <summary>Changement d'état de la protection en temps réel (événement ProtectionStateChanged).</summary>
public sealed record RealtimeStateChangedEvent(RealtimeState Previous, RealtimeState Current, string Message);

/// <summary>Notification de fin d'analyse.</summary>
public sealed record ScanCompletedNotification(ScanProgress Progress, DetectionStatus Verdict, long DurationMs, string? Notes);
