using Upline.Security.Common;

namespace Upline.Security.Contracts.Scanning;

public enum ScanType
{
    Quick = 0,
    Full = 1,
    Custom = 2,
    SingleFile = 3,
    RemovableDrive = 4,
}

public enum ScanStatus
{
    Pending = 0,
    Queued = 1,
    Running = 2,
    Completed = 3,
    CompletedWithWarnings = 4,
    Cancelled = 5,
    Failed = 6,
}

/// <summary>
/// État d'une analyse. <see cref="ThreatsFound"/> compte les détections confirmées,
/// <see cref="SuspiciousFound"/> les simples soupçons, <see cref="ErrorsCount"/> les fichiers ou
/// dossiers qui n'ont pas pu être analysés (jamais comptés comme sains).
/// </summary>
public sealed record ScanProgress(
    Guid ScanId,
    ScanStatus Status,
    long FilesScanned,
    int ThreatsFound,
    int ErrorsCount,
    string? CurrentTarget,
    DateTime UpdatedAt,
    ScanType ScanType = ScanType.Quick,
    DateTime? StartedAt = null,
    int SuspiciousFound = 0,
    long BytesScanned = 0)
{
    public bool IsFinished => Status is ScanStatus.Completed or ScanStatus.CompletedWithWarnings or ScanStatus.Cancelled or ScanStatus.Failed;
}

/// <summary>Demande d'analyse transmise par l'interface.</summary>
public sealed record ScanRequest(ScanType ScanType, IReadOnlyList<string>? Targets = null)
{
    public const int MaxTargets = 64;

    /// <summary>Valide la demande. Les cibles sont obligatoires pour Custom, SingleFile et RemovableDrive.</summary>
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        var targets = Targets ?? [];

        if (!Enum.IsDefined(ScanType))
        {
            errors.Add("Type d'analyse inconnu.");
            return errors;
        }

        var needsTargets = ScanType is ScanType.Custom or ScanType.SingleFile or ScanType.RemovableDrive;
        if (needsTargets && targets.Count == 0)
        {
            errors.Add("Au moins une cible est requise pour ce type d'analyse.");
        }

        if (!needsTargets && targets.Count > 0)
        {
            errors.Add("Ce type d'analyse n'accepte pas de cibles.");
        }

        if (ScanType == ScanType.SingleFile && targets.Count > 1)
        {
            errors.Add("L'analyse individuelle accepte une seule cible.");
        }

        if (targets.Count > MaxTargets)
        {
            errors.Add($"Trop de cibles (maximum {MaxTargets}).");
        }

        foreach (var target in targets)
        {
            if (!PathValidator.TryValidateClientPath(target, out _, out var error))
            {
                errors.Add($"Cible invalide : {error}");
            }
        }

        return errors;
    }
}

/// <summary>Origine d'une analyse.</summary>
public enum ScanOrigin
{
    Manual = 0,
    Scheduled = 1,
    Realtime = 2,
}

/// <summary>Service d'analyse antivirus.</summary>
public interface IScanService
{
    /// <summary>Démarre une analyse en arrière-plan et renvoie immédiatement son état initial.</summary>
    Task<ScanProgress> StartAsync(ScanRequest request, string requestedBy, ScanOrigin origin, CancellationToken cancellationToken);

    /// <summary>Analyse en cours, s'il y en a une.</summary>
    ScanProgress? Current { get; }

    Task<bool> CancelAsync(Guid scanId, CancellationToken cancellationToken);

    Task<ScanProgress?> GetProgressAsync(Guid scanId, CancellationToken cancellationToken);
}
