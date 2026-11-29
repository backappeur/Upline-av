using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Scanner.Core;

/// <summary>Réglages effectifs d'une analyse, lus au démarrage de celle-ci.</summary>
public sealed record ScanSettingsSnapshot(
    long MaxFileSizeBytes,
    int MaxCpuPercent,
    bool AutoQuarantine,
    IReadOnlyList<string> ExcludedPaths,
    IReadOnlyList<string> ExcludedExtensions,
    IReadOnlySet<string> ExcludedHashes)
{
    public const long DefaultMaxFileSizeBytes = 512L * 1024 * 1024;

    public static ScanSettingsSnapshot Default { get; } = new(DefaultMaxFileSizeBytes, 50, true, [], [], new HashSet<string>(StringComparer.Ordinal));
}

public interface IScanSettingsProvider
{
    Task<ScanSettingsSnapshot> GetAsync(ScanType scanType, CancellationToken cancellationToken);
}

/// <summary>Action effectivement appliquée à une menace.</summary>
public enum ThreatResponse
{
    /// <summary>Aucune action (soupçon, ou quarantaine automatique désactivée).</summary>
    None = 0,
    Quarantined = 1,
    QuarantineFailed = 2,
}

/// <summary>Bilan final d'une analyse.</summary>
public sealed record ScanCompletion(
    ScanStatus Status,
    DetectionStatus Verdict,
    long FilesScanned,
    int ThreatsFound,
    int SuspiciousFound,
    int ErrorsCount,
    long BytesScanned,
    long DurationMs,
    string EnginesUsed,
    string? Notes,
    DateTime CompletedAt);

/// <summary>Persistance des analyses (implémentée par l'agent ; le scanner ne connaît pas SQLite).</summary>
public interface IScanStore
{
    Task<Guid> CreateJobAsync(ScanRequest request, ScanOrigin origin, string requestedBy, DateTime createdAt, CancellationToken cancellationToken);

    Task MarkRunningAsync(Guid scanId, DateTime startedAt, CancellationToken cancellationToken);

    /// <summary>Enregistre un fichier notable (menace, soupçon, erreur). Les fichiers sains ne sont que comptés.</summary>
    Task<Guid> RecordFileAsync(Guid scanId, FileVerdict verdict, CancellationToken cancellationToken);

    Task<Guid> RecordThreatAsync(Guid scanId, Guid scannedFileId, FileVerdict verdict, CancellationToken cancellationToken);

    Task SetThreatResponseAsync(Guid threatId, ThreatResponse response, CancellationToken cancellationToken);

    Task UpdateCountersAsync(Guid scanId, ScanProgress progress, CancellationToken cancellationToken);

    Task CompleteAsync(Guid scanId, ScanCompletion completion, CancellationToken cancellationToken);
}

/// <summary>Événement de menace transmis à l'interface et au journal.</summary>
public sealed record ThreatFound(Guid ScanId, Guid ThreatId, FileVerdict Verdict, ThreatResponse Response, Guid? QuarantineItemId);

/// <summary>Diffusion des événements d'analyse (notifications Named Pipe, journal d'activité).</summary>
public interface IScanEventSink
{
    Task OnStartedAsync(ScanProgress progress, CancellationToken cancellationToken);

    Task OnProgressAsync(ScanProgress progress, CancellationToken cancellationToken);

    Task OnThreatAsync(ThreatFound threat, CancellationToken cancellationToken);

    Task OnCompletedAsync(ScanProgress progress, ScanCompletion completion, CancellationToken cancellationToken);
}
