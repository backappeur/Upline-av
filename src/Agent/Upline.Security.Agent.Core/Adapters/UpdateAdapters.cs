using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Updates;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Updates.Core;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Persistance du pipeline de mise à jour (UpdatePackages, UpdateVerification, UpdateHistory).</summary>
public sealed class UpdateStore(IDbContextFactory<UplineDbContext> factory) : IUpdateStore
{
    public async Task<IReadOnlyList<StoredUpdatePackage>> SaveOfferedAsync(IReadOnlyList<UpdateManifestEntry> entries, DateTime receivedAt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entries);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var result = new List<StoredUpdatePackage>();
        foreach (var entry in entries)
        {
            var sha = Sha256Hash.Normalize(entry.Sha256);
            var existing = await db.UpdatePackages.FirstOrDefaultAsync(p => p.PackageId == entry.Id && p.Version == entry.Version, cancellationToken).ConfigureAwait(false);
            if (existing is null)
            {
                existing = new UpdatePackage
                {
                    PackageId = entry.Id,
                    Version = entry.Version,
                    UpdateType = entry.Type,
                    Sha256 = sha,
                    SizeBytes = entry.Size,
                    PublishedAt = entry.PublishedAt,
                    ReceivedAt = receivedAt,
                    Status = UpdateStatus.Available,
                    StoredFileName = entry.File,
                };
                db.UpdatePackages.Add(existing);
            }
            else if (!string.Equals(existing.Sha256, sha, StringComparison.Ordinal) && existing.Status != UpdateStatus.Completed)
            {
                // Même identifiant et même version mais contenu différent : la nouvelle offre remplace l'ancienne.
                existing.Sha256 = sha;
                existing.SizeBytes = entry.Size;
                existing.StoredFileName = entry.File;
                existing.ReceivedAt = receivedAt;
                existing.Status = UpdateStatus.Available;
            }

            result.Add(ToStored(existing));
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return result;
    }

    public async Task<StoredUpdatePackage?> GetAsync(Guid id, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var package = await db.UpdatePackages.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, cancellationToken).ConfigureAwait(false);
        return package is null ? null : ToStored(package);
    }

    public async Task<IReadOnlyList<StoredUpdatePackage>> ListOfferedAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var packages = await db.UpdatePackages.AsNoTracking().Where(p => p.Status != UpdateStatus.Completed).ToListAsync(cancellationToken).ConfigureAwait(false);
        return packages.Select(ToStored).ToList();
    }

    public async Task SetStatusAsync(Guid id, UpdateStatus status, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.UpdatePackages.Where(p => p.Id == id).ExecuteUpdateAsync(s => s.SetProperty(p => p.Status, status), cancellationToken).ConfigureAwait(false);
    }

    public async Task RecordStepsAsync(Guid id, IReadOnlyList<UpdateStepResult> steps, DateTime at, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(steps);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        foreach (var step in steps)
        {
            db.UpdateVerification.Add(new UpdateVerification
            {
                UpdatePackageId = id,
                Step = Map(step.Step),
                Succeeded = step.Succeeded,
                Details = Truncate(step.Details),
                VerifiedAt = at,
            });
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<Guid> StartHistoryAsync(Guid packageId, string? fromVersion, string toVersion, DateTime at, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var entry = new UpdateHistoryEntry
        {
            UpdatePackageId = packageId,
            FromVersion = fromVersion,
            ToVersion = toVersion,
            Status = UpdateStatus.Downloading,
            StartedAt = at,
        };
        db.UpdateHistory.Add(entry);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return entry.Id;
    }

    public async Task CompleteHistoryAsync(Guid historyId, UpdateStatus status, string message, DateTime at, CancellationToken cancellationToken)
    {
        var text = Truncate(message);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.UpdateHistory.Where(h => h.Id == historyId)
            .ExecuteUpdateAsync(s => s.SetProperty(h => h.Status, status).SetProperty(h => h.CompletedAt, at).SetProperty(h => h.Message, text), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<UpdateHistoryItemDto>> ListHistoryAsync(int max, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.UpdateHistory.AsNoTracking()
            .Include(h => h.UpdatePackage)
            .OrderByDescending(h => h.StartedAt)
            .Take(Math.Clamp(max, 1, 200))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return rows.Select(h => new UpdateHistoryItemDto(
            h.Id,
            h.UpdatePackage?.UpdateType ?? UpdateType.Signatures,
            h.FromVersion,
            h.ToVersion,
            h.Status,
            h.StartedAt,
            h.CompletedAt,
            h.Message)).ToList();
    }

    public async Task<DateTime?> GetLastSuccessAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.UpdateHistory.AsNoTracking()
            .Where(h => h.Status == UpdateStatus.Completed)
            .OrderByDescending(h => h.CompletedAt)
            .Select(h => h.CompletedAt)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
    }

    private static StoredUpdatePackage ToStored(UpdatePackage p) =>
        new(p.Id, p.PackageId, p.UpdateType, p.Version, p.Sha256, p.SizeBytes, p.PublishedAt, p.Status, p.StoredFileName ?? string.Empty);

    private static string Truncate(string value) => value.Length <= 4000 ? value : value[..3997] + "...";

    private static VerificationStep Map(UpdatePipelineStep step) => step switch
    {
        UpdatePipelineStep.Availability => VerificationStep.Availability,
        UpdatePipelineStep.Download => VerificationStep.Download,
        UpdatePipelineStep.Manifest => VerificationStep.Manifest,
        UpdatePipelineStep.Signature => VerificationStep.Signature,
        UpdatePipelineStep.Hash => VerificationStep.Hash,
        UpdatePipelineStep.Compatibility => VerificationStep.Compatibility,
        UpdatePipelineStep.Installation => VerificationStep.Installation,
        UpdatePipelineStep.Health => VerificationStep.Health,
        UpdatePipelineStep.Validation => VerificationStep.Validation,
        _ => VerificationStep.Rollback,
    };
}

/// <summary>Paramètres de mise à jour stockés dans AppSettings (chaque modification est auditée).</summary>
public sealed class UpdateSettingsStore(ConfigurationService configuration) : IUpdateSettingsStore
{
    public const string SystemActor = "updates.core";

    public async Task<UpdateSettingsDto> GetAsync(CancellationToken cancellationToken) =>
        new(
            await configuration.GetAsync(SettingKeys.UpdatesSource, cancellationToken).ConfigureAwait(false),
            await configuration.GetBoolAsync(SettingKeys.UpdatesAutomatic, cancellationToken).ConfigureAwait(false),
            await configuration.GetIntAsync(SettingKeys.UpdatesCheckIntervalHours, cancellationToken).ConfigureAwait(false));

    public async Task SaveAsync(UpdateSettingsDto settings, string changedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        await configuration.SetAsync(SettingKeys.UpdatesSource, settings.Source, changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.UpdatesCheckIntervalHours, settings.CheckIntervalHours.ToString(CultureInfo.InvariantCulture), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.UpdatesAutomatic, settings.Automatic ? "true" : "false", changedBy, cancellationToken).ConfigureAwait(false);
    }

    public async Task<DateTime?> GetLastCheckAsync(CancellationToken cancellationToken)
    {
        var value = await configuration.GetAsync(SettingKeys.UpdatesLastCheckAt, cancellationToken).ConfigureAwait(false);
        return DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? DateTime.SpecifyKind(at.ToUniversalTime(), DateTimeKind.Utc) : null;
    }

    public Task SetLastCheckAsync(DateTime at, CancellationToken cancellationToken) =>
        configuration.SetAsync(SettingKeys.UpdatesLastCheckAt, at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), SystemActor, cancellationToken);
}

/// <summary>Notifications UpdateAvailable / UpdateCompleted, journal d'activité et historique des contenus.</summary>
public sealed partial class UpdateEventSink(
    INotificationPublisher publisher,
    IActivityJournal journal,
    DetectionContentRecorder recorder,
    ILogger<UpdateEventSink> logger) : IUpdateEventSink
{
    public async Task UpdatesAvailableAsync(IReadOnlyList<UpdateInfo> updates, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(updates);
        await SafePublishAsync(NotificationTypes.UpdateAvailable, updates, cancellationToken).ConfigureAwait(false);
        var list = string.Join(", ", updates.Select(u => $"{UpdateService.Label(u.Type)} {u.Version}"));
        await journal.WriteAsync(LogLevelKind.Information, LogCategory.Update, "UpdateAvailable", $"Mise(s) à jour disponible(s) : {list}.", cancellationToken).ConfigureAwait(false);
    }

    public async Task UpdateCompletedAsync(UpdateCompletedEvent update, string requestedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(update);
        if (update.Status == UpdateStatus.Completed)
        {
            try
            {
                await recorder.RunAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (DbUpdateException ex)
            {
                LogRecordFailed(logger, ex);
            }
        }

        await SafePublishAsync(NotificationTypes.UpdateCompleted, update, cancellationToken).ConfigureAwait(false);
        var level = update.Status switch
        {
            UpdateStatus.Completed => LogLevelKind.Information,
            UpdateStatus.RolledBack => LogLevelKind.Error,
            _ => LogLevelKind.Warning,
        };
        var eventType = update.Status switch
        {
            UpdateStatus.Completed => "UpdateCompleted",
            UpdateStatus.RolledBack => "UpdateRolledBack",
            _ => "UpdateRejected",
        };
        await journal.WriteAsync(level, LogCategory.Update, eventType, $"{update.Message} (demandé par {requestedBy})", cancellationToken).ConfigureAwait(false);
    }

    private async Task SafePublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken)
    {
        try
        {
            await publisher.PublishAsync(eventType, payload, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Une interface déconnectée ne doit jamais interrompre une mise à jour.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogPublishFailed(logger, ex, eventType);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Diffusion de la notification {EventType} impossible")]
    private static partial void LogPublishFailed(ILogger logger, Exception exception, string eventType);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Enregistrement des versions de contenu impossible après mise à jour")]
    private static partial void LogRecordFailed(ILogger logger, Exception exception);
}
