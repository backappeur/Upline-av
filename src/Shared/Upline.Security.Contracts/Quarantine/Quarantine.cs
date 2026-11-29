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
    DateTime CreatedAt);

public sealed record QuarantineIsolationRequest(string FilePath, string Sha256, string ThreatName, Guid? ThreatEventId);

public sealed record QuarantineOperationResult(Guid ItemId, bool Succeeded, QuarantineStatus Status, string Message);

/// <summary>Quarantaine sécurisée (implémentation prévue en V2.0). L'interface n'accède jamais aux binaires.</summary>
public interface IQuarantineService
{
    Task<QuarantineItem> IsolateAsync(QuarantineIsolationRequest request, CancellationToken cancellationToken);

    Task<IReadOnlyList<QuarantineItem>> GetItemsAsync(CancellationToken cancellationToken);

    /// <summary>Restauration contrôlée : déclenche une nouvelle vérification avant remise en place.</summary>
    Task<QuarantineOperationResult> RestoreAsync(Guid itemId, string requestedBy, CancellationToken cancellationToken);

    Task<QuarantineOperationResult> DeleteAsync(Guid itemId, string requestedBy, CancellationToken cancellationToken);
}
