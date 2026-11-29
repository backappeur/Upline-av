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

public sealed record ScanProgress(
    Guid ScanId,
    ScanStatus Status,
    long FilesScanned,
    int ThreatsFound,
    int ErrorsCount,
    string? CurrentTarget,
    DateTime UpdatedAt);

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

/// <summary>Service d'analyse antivirus (implémentation prévue en V2.0).</summary>
public interface IScanService
{
    Task<ScanProgress> StartAsync(ScanRequest request, string requestedBy, CancellationToken cancellationToken);

    Task<bool> CancelAsync(Guid scanId, CancellationToken cancellationToken);

    Task<ScanProgress?> GetProgressAsync(Guid scanId, CancellationToken cancellationToken);
}
