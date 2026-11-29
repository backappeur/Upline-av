using Upline.Security.Contracts.Updates;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Updates.Core;

/// <summary>Répertoires de travail et version de l'agent.</summary>
public sealed record UpdateEnvironment(string StagingDirectory, string BackupDirectory, Version AgentVersion);

/// <summary>Paquet connu (proposé par une source lors d'une vérification).</summary>
public sealed record StoredUpdatePackage(
    Guid Id,
    string PackageId,
    UpdateType Type,
    string Version,
    string Sha256,
    long SizeBytes,
    DateTime PublishedAt,
    UpdateStatus Status,
    string FileName);

/// <summary>Persistance des paquets, des vérifications et de l'historique (tables UpdatePackages, UpdateVerification, UpdateHistory).</summary>
public interface IUpdateStore
{
    Task<IReadOnlyList<StoredUpdatePackage>> SaveOfferedAsync(IReadOnlyList<UpdateManifestEntry> entries, DateTime receivedAt, CancellationToken cancellationToken);

    Task<StoredUpdatePackage?> GetAsync(Guid id, CancellationToken cancellationToken);

    Task<IReadOnlyList<StoredUpdatePackage>> ListOfferedAsync(CancellationToken cancellationToken);

    Task SetStatusAsync(Guid id, UpdateStatus status, CancellationToken cancellationToken);

    Task RecordStepsAsync(Guid id, IReadOnlyList<UpdateStepResult> steps, DateTime at, CancellationToken cancellationToken);

    Task<Guid> StartHistoryAsync(Guid packageId, string? fromVersion, string toVersion, DateTime at, CancellationToken cancellationToken);

    Task CompleteHistoryAsync(Guid historyId, UpdateStatus status, string message, DateTime at, CancellationToken cancellationToken);

    Task<IReadOnlyList<UpdateHistoryItemDto>> ListHistoryAsync(int max, CancellationToken cancellationToken);

    Task<DateTime?> GetLastSuccessAsync(CancellationToken cancellationToken);
}

/// <summary>Paramètres persistés (source, automatique, intervalle, date de dernière vérification).</summary>
public interface IUpdateSettingsStore
{
    Task<UpdateSettingsDto> GetAsync(CancellationToken cancellationToken);

    Task SaveAsync(UpdateSettingsDto settings, string changedBy, CancellationToken cancellationToken);

    Task<DateTime?> GetLastCheckAsync(CancellationToken cancellationToken);

    Task SetLastCheckAsync(DateTime at, CancellationToken cancellationToken);
}

/// <summary>Notifications et journal d'activité.</summary>
public interface IUpdateEventSink
{
    Task UpdatesAvailableAsync(IReadOnlyList<UpdateInfo> updates, CancellationToken cancellationToken);

    Task UpdateCompletedAsync(UpdateCompletedEvent update, string requestedBy, CancellationToken cancellationToken);
}
