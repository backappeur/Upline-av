using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Protection.Quarantine;

/// <summary>Élément de quarantaine tel que persisté par l'agent.</summary>
public sealed record QuarantineEntry(
    Guid Id,
    Guid? ThreatEventId,
    string OriginalPath,
    string StoredFileName,
    string Sha256,
    long FileSize,
    string ThreatName,
    QuarantineStatus Status,
    DateTime CreatedAt,
    DateTime UpdatedAt)
{
    public QuarantineItem ToItem() => new(Id, OriginalPath, Sha256, ThreatName, Status, CreatedAt, FileSize, UpdatedAt);
}

public enum QuarantineOperation
{
    Isolate = 0,
    Restore = 1,
    Delete = 2,
    VerifyIntegrity = 3,
}

/// <summary>Persistance de la quarantaine et de son historique (implémentée par l'agent).</summary>
public interface IQuarantineStore
{
    Task AddAsync(QuarantineEntry entry, string performedBy, CancellationToken cancellationToken);

    Task<QuarantineEntry?> GetAsync(Guid id, CancellationToken cancellationToken);

    Task<IReadOnlyList<QuarantineEntry>> ListAsync(CancellationToken cancellationToken);

    /// <summary>Enregistre une opération (réussie ou non) et, le cas échéant, le nouveau statut.</summary>
    Task RecordOperationAsync(Guid id, QuarantineOperation operation, bool succeeded, QuarantineStatus? newStatus, string performedBy, string message, CancellationToken cancellationToken);
}

public sealed record QuarantinePaths(string VaultDirectory, string KeyFile);

/// <summary>
/// Quarantaine : isolement chiffré, restauration contrôlée (vérification d'intégrité, nouvelle
/// analyse, confirmation obligatoire si le fichier est toujours détecté), suppression définitive.
/// Chaque opération est enregistrée. Les restaurations et suppressions sont réservées aux
/// administrateurs par le canal de commande (niveau « Administer »).
/// </summary>
public sealed partial class QuarantineService(
    QuarantinePaths paths,
    IQuarantineStore store,
    IFileAnalyzer analyzer,
    IClock clock,
    ILogger<QuarantineService> logger) : IQuarantineService, ISecurityModule, IDisposable
{
    public const string Id = "protection.quarantine";
    public const string SystemActor = "UPLINE SECURITY (analyse)";

    private readonly Lazy<QuarantineVault> _vault = new(() => new QuarantineVault(paths.VaultDirectory, paths.KeyFile));
    private readonly SemaphoreSlim _operations = new(1, 1);

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Protection;

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        _ = _vault.Value;
        return Task.CompletedTask;
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public void Dispose() => _operations.Dispose();

    public async Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        try
        {
            _ = _vault.Value;
            var items = await store.ListAsync(cancellationToken).ConfigureAwait(false);
            var isolated = items.Count(i => i.Status == QuarantineStatus.Isolated);
            return new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, $"Coffre chiffré opérationnel : {isolated} élément(s) isolé(s).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new ModuleHealth(Id, Version, ModuleStatus.Faulted, clock.UtcNow, $"Coffre de quarantaine inaccessible : {ex.Message}");
        }
    }

    public async Task<QuarantineItem> IsolateAsync(QuarantineIsolationRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var expected = Sha256Hash.Normalize(request.Sha256);
        var fullPath = Path.GetFullPath(request.FilePath);
        await _operations.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string storedName;
            string actualHash;
            long length;

            // Lecture partagée en lecture seule : personne ne peut modifier le fichier pendant la copie.
            await using (var source = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                (storedName, actualHash, length) = await _vault.Value.StoreAsync(source, cancellationToken).ConfigureAwait(false);
            }

            if (!string.Equals(actualHash, expected, StringComparison.Ordinal))
            {
                _vault.Value.Delete(storedName);
                throw new UplineValidationException("Le fichier a changé depuis son analyse : mise en quarantaine annulée.");
            }

            var now = clock.UtcNow;
            var entry = new QuarantineEntry(Guid.CreateVersion7(), request.ThreatEventId, fullPath, storedName, actualHash, length, request.ThreatName, QuarantineStatus.Isolated, now, now);
            try
            {
                File.Delete(fullPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // L'original n'a pas pu être retiré (verrouillé) : la copie chiffrée est inutile.
                _vault.Value.Delete(storedName);
                var failed = entry with { Status = QuarantineStatus.Failed, StoredFileName = "-" };
                await store.AddAsync(failed, SystemActor, cancellationToken).ConfigureAwait(false);
                await store.RecordOperationAsync(failed.Id, QuarantineOperation.Isolate, false, QuarantineStatus.Failed, SystemActor, $"Fichier verrouillé ou protégé : {ex.Message}", cancellationToken).ConfigureAwait(false);
                LogIsolationFailed(logger, fullPath, ex);
                return failed.ToItem();
            }

            await store.AddAsync(entry, SystemActor, cancellationToken).ConfigureAwait(false);
            await store.RecordOperationAsync(entry.Id, QuarantineOperation.Isolate, true, QuarantineStatus.Isolated, SystemActor, $"{request.ThreatName} isolé et chiffré.", cancellationToken).ConfigureAwait(false);
            LogIsolated(logger, fullPath, request.ThreatName);
            return entry.ToItem();
        }
        finally
        {
            _operations.Release();
        }
    }

    public async Task<IReadOnlyList<QuarantineItem>> GetItemsAsync(CancellationToken cancellationToken) =>
        (await store.ListAsync(cancellationToken).ConfigureAwait(false)).Select(e => e.ToItem()).ToList();

    public async Task<QuarantineOperationResult> RestoreAsync(Guid itemId, string requestedBy, bool force, CancellationToken cancellationToken)
    {
        await _operations.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var entry = await RequireIsolatedAsync(itemId, cancellationToken).ConfigureAwait(false);
            var vault = _vault.Value;
            var staging = Path.Combine(paths.VaultDirectory, $"restore-{entry.Id:N}.tmp");
            try
            {
                string hash;
                await using (var output = new FileStream(staging, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous))
                {
                    hash = await vault.ExtractAsync(entry.StoredFileName, output, cancellationToken).ConfigureAwait(false);
                }

                if (!string.Equals(hash, entry.Sha256, StringComparison.Ordinal))
                {
                    await store.RecordOperationAsync(entry.Id, QuarantineOperation.VerifyIntegrity, false, null, requestedBy, "Empreinte différente de celle enregistrée : restauration refusée.", cancellationToken).ConfigureAwait(false);
                    return new QuarantineOperationResult(entry.Id, false, entry.Status, "Intégrité non vérifiée : le contenu ne correspond pas à l'empreinte enregistrée.");
                }

                // Nouvelle analyse avec les bases actuelles avant toute remise en place.
                var verdict = await analyzer.AnalyzeFileAsync(Guid.CreateVersion7(), staging, cancellationToken).ConfigureAwait(false);
                if (verdict.Status == DetectionStatus.Detected && !force)
                {
                    await store.RecordOperationAsync(entry.Id, QuarantineOperation.Restore, false, null, requestedBy, $"Toujours détecté ({verdict.ThreatName}) : confirmation requise.", cancellationToken).ConfigureAwait(false);
                    return new QuarantineOperationResult(entry.Id, false, entry.Status, $"Ce fichier est toujours détecté comme {verdict.ThreatName}. Le restaurer l'exposerait de nouveau.", RequiresConfirmation: true);
                }

                var target = AvailableRestorePath(entry.OriginalPath);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Move(staging, target);
                vault.Delete(entry.StoredFileName);
                var note = verdict.Status == DetectionStatus.Detected
                    ? $"Restauré malgré la détection {verdict.ThreatName} (confirmation administrateur)."
                    : $"Restauré après nouvelle analyse ({verdict.Status}).";
                await store.RecordOperationAsync(entry.Id, QuarantineOperation.Restore, true, QuarantineStatus.Restored, requestedBy, $"{note} Emplacement : {target}", cancellationToken).ConfigureAwait(false);
                LogRestored(logger, target, requestedBy, force);
                return new QuarantineOperationResult(entry.Id, true, QuarantineStatus.Restored, note, RestoredPath: target);
            }
            finally
            {
                if (File.Exists(staging))
                {
                    File.Delete(staging);
                }
            }
        }
        finally
        {
            _operations.Release();
        }
    }

    public async Task<QuarantineOperationResult> DeleteAsync(Guid itemId, string requestedBy, CancellationToken cancellationToken)
    {
        await _operations.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var entry = await RequireIsolatedAsync(itemId, cancellationToken).ConfigureAwait(false);
            _vault.Value.Delete(entry.StoredFileName);
            await store.RecordOperationAsync(entry.Id, QuarantineOperation.Delete, true, QuarantineStatus.Deleted, requestedBy, "Supprimé définitivement de la quarantaine.", cancellationToken).ConfigureAwait(false);
            LogDeleted(logger, entry.OriginalPath, requestedBy);
            return new QuarantineOperationResult(entry.Id, true, QuarantineStatus.Deleted, "Fichier supprimé définitivement.");
        }
        finally
        {
            _operations.Release();
        }
    }

    private async Task<QuarantineEntry> RequireIsolatedAsync(Guid itemId, CancellationToken cancellationToken)
    {
        var entry = await store.GetAsync(itemId, cancellationToken).ConfigureAwait(false)
            ?? throw new UplineValidationException("Élément de quarantaine introuvable.");
        if (entry.Status != QuarantineStatus.Isolated)
        {
            throw new UplineValidationException($"Cet élément n'est plus en quarantaine (statut : {entry.Status}).");
        }

        if (!_vault.Value.Exists(entry.StoredFileName))
        {
            throw new UplineValidationException("Le fichier chiffré est absent du coffre de quarantaine.");
        }

        return entry;
    }

    /// <summary>Ne remplace jamais un fichier existant : ajoute « (restauré n) » au besoin.</summary>
    private static string AvailableRestorePath(string original)
    {
        if (!File.Exists(original))
        {
            return original;
        }

        var directory = Path.GetDirectoryName(original)!;
        var name = Path.GetFileNameWithoutExtension(original);
        var extension = Path.GetExtension(original);
        for (var i = 1; i < 1000; i++)
        {
            var candidate = Path.Combine(directory, $"{name} (restauré {i}){extension}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new UplineValidationException("Impossible de trouver un nom libre pour la restauration.");
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Menace {Threat} isolée : {Path}")]
    private static partial void LogIsolated(ILogger logger, string path, string threat);

    [LoggerMessage(Level = LogLevel.Error, Message = "Isolement impossible : {Path}")]
    private static partial void LogIsolationFailed(ILogger logger, string path, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Restauration de quarantaine vers {Path} par {User} (forcée : {Forced})")]
    private static partial void LogRestored(ILogger logger, string path, string user, bool forced);

    [LoggerMessage(Level = LogLevel.Information, Message = "Suppression définitive de quarantaine ({Path}) par {User}")]
    private static partial void LogDeleted(ILogger logger, string path, string user);
}
