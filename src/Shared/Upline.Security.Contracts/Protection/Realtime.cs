using Upline.Security.Common;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Contracts.Protection;

/// <summary>État de fonctionnement de la protection en temps réel.</summary>
public enum RealtimeState
{
    /// <summary>Désactivée par un administrateur.</summary>
    Disabled = 0,
    Starting = 1,

    /// <summary>Tous les dossiers configurés sont surveillés.</summary>
    Active = 2,

    /// <summary>Fonctionne, mais avec une couverture réduite (dossier inaccessible, événements perdus…).</summary>
    Degraded = 3,

    /// <summary>Aucun dossier n'a pu être surveillé ou les moteurs de détection sont indisponibles.</summary>
    Faulted = 4,
}

/// <summary>Événement à l'origine d'une analyse en temps réel.</summary>
public enum RealtimeTrigger
{
    Created = 0,
    Modified = 1,
    Renamed = 2,
    Executed = 3,
}

/// <summary>Réglages de la protection en temps réel (modifiables par un administrateur).</summary>
public sealed record RealtimeSettingsDto(
    bool Enabled = true,
    bool AutoQuarantine = true,
    bool TerminateProcesses = true,
    bool ScanAllFiles = false,
    IReadOnlyList<string>? ExtraPaths = null)
{
    public const int MaxExtraPaths = 16;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        var paths = ExtraPaths ?? [];
        if (paths.Count > MaxExtraPaths)
        {
            errors.Add($"Trop de dossiers supplémentaires (maximum {MaxExtraPaths}).");
        }

        foreach (var path in paths)
        {
            if (!PathValidator.TryValidateClientPath(path, out _, out var error))
            {
                errors.Add($"Dossier invalide : {error}");
            }
            else if (path.Contains('|', StringComparison.Ordinal))
            {
                errors.Add("Dossier invalide : caractère '|' interdit.");
            }
        }

        return errors;
    }
}

/// <summary>Dossier surveillé et état réel de sa surveillance.</summary>
public sealed record RealtimeWatchedPathDto(string Path, bool IsDefault, bool IsActive, string? Error);

/// <summary>Détection récente de la protection en temps réel.</summary>
public sealed record RealtimeDetectionDto(
    Guid ThreatId,
    DateTime DetectedAt,
    string FilePath,
    string ThreatName,
    DetectionStatus Status,
    ThreatSeverity Severity,
    string ActionTaken,
    RealtimeTrigger? Trigger,
    string? ProcessName);

/// <summary>
/// État complet de la protection en temps réel (realtime.get). Les compteurs « session » portent
/// sur la période depuis le démarrage du service ; <see cref="TotalThreatsBlocked"/> sur tout l'historique.
/// </summary>
public sealed record RealtimeStatusDto(
    RealtimeState State,
    string Message,
    RealtimeSettingsDto Settings,
    IReadOnlyList<RealtimeWatchedPathDto> WatchedPaths,
    bool ExecutionMonitoringActive,
    string ExecutionMonitoringMessage,
    DateTime? ActiveSince,
    long FilesAnalyzed,
    int ThreatsBlocked,
    int SuspiciousFound,
    int NotAnalyzed,
    long EventsDropped,
    int QueueLength,
    DateTime? LastAnalysisAt,
    int TotalThreatsBlocked,
    IReadOnlyList<RealtimeDetectionDto> RecentDetections);

/// <summary>Protection en temps réel, telle qu'exposée au canal de commande.</summary>
public interface IRealtimeProtection
{
    Task<RealtimeStatusDto> GetStatusAsync(CancellationToken cancellationToken);

    /// <summary>Applique et persiste de nouveaux réglages (administrateur), puis redémarre la surveillance si nécessaire.</summary>
    Task<RealtimeStatusDto> ConfigureAsync(RealtimeSettingsDto settings, string changedBy, CancellationToken cancellationToken);
}
