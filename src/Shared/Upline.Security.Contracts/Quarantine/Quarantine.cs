namespace Upline.Security.Contracts.Quarantine;

public enum QuarantineStatus
{
    Isolated = 0,
    Restored = 1,
    Deleted = 2,
    Failed = 3,
}

public sealed record QuarantineItem(
    Guid Id,
    string OriginalPath,
    string Sha256,
    string ThreatName,
    QuarantineStatus Status,
    DateTime CreatedAt,
    long FileSize = 0,
    DateTime? UpdatedAt = null);

public sealed record QuarantineIsolationRequest(string FilePath, string Sha256, string ThreatName, Guid? ThreatEventId);

/// <summary>
/// Résultat d'une opération de quarantaine. <see cref="RequiresConfirmation"/> indique qu'une
/// restauration a été refusée car le fichier est toujours détecté : elle n'aura lieu qu'avec
/// une confirmation explicite (<c>force</c>) d'un administrateur.
/// </summary>
public sealed record QuarantineOperationResult(Guid ItemId, bool Succeeded, QuarantineStatus Status, string Message, bool RequiresConfirmation = false, string? RestoredPath = null);

/// <summary>Quarantaine sécurisée. L'interface n'accède jamais aux binaires.</summary>
public interface IQuarantineService
{
    Task<QuarantineItem> IsolateAsync(QuarantineIsolationRequest request, CancellationToken cancellationToken);

    Task<IReadOnlyList<QuarantineItem>> GetItemsAsync(CancellationToken cancellationToken);

    /// <summary>Restauration contrôlée : déclenche une nouvelle vérification avant remise en place.</summary>
    Task<QuarantineOperationResult> RestoreAsync(Guid itemId, string requestedBy, bool force, CancellationToken cancellationToken);

    Task<QuarantineOperationResult> DeleteAsync(Guid itemId, string requestedBy, CancellationToken cancellationToken);
}
