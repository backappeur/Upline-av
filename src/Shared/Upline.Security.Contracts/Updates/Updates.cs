namespace Upline.Security.Contracts.Updates;

public enum UpdateType
{
    Agent = 0,
    Engine = 1,
    Signatures = 2,
    YaraRules = 3,
}

public enum UpdateStatus
{
    Available = 0,
    Downloading = 1,
    Verifying = 2,
    Installing = 3,
    Completed = 4,
    Failed = 5,
    RolledBack = 6,
}

public sealed record UpdateInfo(Guid Id, UpdateType Type, string Version, DateTime PublishedAt, long SizeBytes);

public sealed record UpdateState(
    string AgentVersion,
    string? SignaturesVersion,
    string? YaraRulesVersion,
    DateTime? LastCheckAt,
    DateTime? LastSuccessfulUpdateAt);

public sealed record UpdateResult(Guid UpdateId, UpdateStatus Status, string Message);

/// <summary>
/// Pipeline de mise à jour authentifié (prévu V2.0) : manifeste, signature, SHA-256,
/// compatibilité, installation contrôlée, vérification de santé, rollback.
/// </summary>
public interface IUpdateService
{
    Task<UpdateState> GetStateAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<UpdateInfo>> CheckAsync(CancellationToken cancellationToken);

    Task<UpdateResult> ApplyAsync(Guid updateId, string requestedBy, CancellationToken cancellationToken);
}
