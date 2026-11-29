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
    ClientSession Client);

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
    double ConfidenceScore);

public sealed record ScanIdRequest(Guid ScanId);

public sealed record QuarantineItemRequest(Guid ItemId);

public sealed record UpdateApplyRequest(Guid UpdateId);

// ---------------------------------------------------------------- notifications

public sealed record EngineHealthChangedEvent(string ModuleId, ModuleStatus PreviousStatus, ModuleStatus CurrentStatus, string Message);

public sealed record AgentLifecycleEvent(string AgentVersion, string Reason);

public sealed record ServiceErrorEvent(string ErrorCode, string Message);
