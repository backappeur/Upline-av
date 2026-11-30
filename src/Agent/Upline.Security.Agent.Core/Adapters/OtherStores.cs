using Microsoft.EntityFrameworkCore;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Protection.Quarantine;
using Upline.Security.Scanner.Core;
using Upline.Security.Scanner.Scheduler;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Réglages d'analyse lus en base (ScanSettings, AppSettings) et exclusions actives de portée « Analyses ».</summary>
public sealed class ScanSettingsProvider(IDbContextFactory<UplineDbContext> factory, Configuration.ConfigurationService configuration, IExclusionProvider exclusionProvider) : IScanSettingsProvider
{
    public async Task<ScanSettingsSnapshot> GetAsync(ScanType scanType, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var setting = await db.ScanSettings.AsNoTracking().FirstOrDefaultAsync(s => s.ScanType == scanType, cancellationToken).ConfigureAwait(false);
        var exclusions = await exclusionProvider.GetAsync(ExclusionScope.Scan, cancellationToken).ConfigureAwait(false);
        var autoQuarantine = await configuration.GetBoolAsync(Configuration.SettingKeys.ScanAutoQuarantine, cancellationToken).ConfigureAwait(false);

        return new ScanSettingsSnapshot(
            setting?.MaxFileSizeBytes is > 0 ? setting.MaxFileSizeBytes : ScanSettingsSnapshot.DefaultMaxFileSizeBytes,
            setting?.MaxCpuPercent is >= 10 and <= 100 ? setting.MaxCpuPercent : 50,
            autoQuarantine,
            exclusions.Paths,
            exclusions.Extensions.ToList(),
            exclusions.Hashes.ToHashSet(StringComparer.Ordinal));
    }
}

/// <summary>Persistance de la quarantaine (QuarantineItems, QuarantineActions, ThreatEvents).</summary>
public sealed class QuarantineStore(IDbContextFactory<UplineDbContext> factory, Common.IClock clock) : IQuarantineStore
{
    public async Task AddAsync(QuarantineEntry entry, string performedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        db.QuarantineItems.Add(new QuarantineItemRecord
        {
            Id = entry.Id,
            ThreatEventId = entry.ThreatEventId,
            OriginalPath = entry.OriginalPath,
            StoredFileName = entry.StoredFileName,
            Sha256 = entry.Sha256,
            FileSize = entry.FileSize,
            ThreatName = entry.ThreatName,
            Status = entry.Status,
            CreatedAt = entry.CreatedAt,
            UpdatedAt = entry.UpdatedAt,
        });
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<QuarantineEntry?> GetAsync(Guid id, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var record = await db.QuarantineItems.AsNoTracking().FirstOrDefaultAsync(q => q.Id == id, cancellationToken).ConfigureAwait(false);
        return record is null ? null : ToEntry(record);
    }

    public async Task<IReadOnlyList<QuarantineEntry>> ListAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var records = await db.QuarantineItems.AsNoTracking().OrderByDescending(q => q.CreatedAt).ToListAsync(cancellationToken).ConfigureAwait(false);
        return records.Select(ToEntry).ToList();
    }

    public async Task RecordOperationAsync(Guid id, QuarantineOperation operation, bool succeeded, QuarantineStatus? newStatus, string performedBy, string message, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var now = clock.UtcNow;
        db.QuarantineActions.Add(new QuarantineAction
        {
            QuarantineItemId = id,
            ActionType = (QuarantineActionType)(int)operation,
            Result = succeeded ? OperationResult.Succeeded : OperationResult.Failed,
            PerformedBy = performedBy,
            PerformedAt = now,
            Message = message.Length > 4000 ? message[..4000] : message,
        });

        if (newStatus is { } status)
        {
            var item = await db.QuarantineItems.FirstAsync(q => q.Id == id, cancellationToken).ConfigureAwait(false);
            item.Status = status;
            item.UpdatedAt = now;
            if (item.ThreatEventId is { } threatId && status is QuarantineStatus.Restored or QuarantineStatus.Deleted)
            {
                var action = status == QuarantineStatus.Restored ? ThreatAction.Restored : ThreatAction.Deleted;
                await db.ThreatEvents.Where(t => t.Id == threatId).ExecuteUpdateAsync(s => s.SetProperty(t => t.ActionTaken, action), cancellationToken).ConfigureAwait(false);
            }
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    private static QuarantineEntry ToEntry(QuarantineItemRecord r) =>
        new(r.Id, r.ThreatEventId, r.OriginalPath, r.StoredFileName, r.Sha256, r.FileSize, r.ThreatName, r.Status, r.CreatedAt, r.UpdatedAt);
}

/// <summary>Persistance des analyses planifiées (table ScheduledTasks).</summary>
public sealed class ScheduleStore(IDbContextFactory<UplineDbContext> factory, Common.IClock clock) : IScheduleStore
{
    public async Task<IReadOnlyList<ScheduleEntry>> ListAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var tasks = await db.ScheduledTasks.AsNoTracking().Where(t => t.TaskType == ScheduledTaskType.Scan).OrderBy(t => t.CreatedAt).ToListAsync(cancellationToken).ConfigureAwait(false);
        return tasks.Select(t => new ScheduleEntry(t.Id, t.Name, t.ScanType ?? ScanType.Quick, t.Recurrence, t.IsEnabled, t.NextRunAt, t.LastRunAt)).ToList();
    }

    public async Task SaveAsync(ScheduleEntry entry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var task = await db.ScheduledTasks.FirstOrDefaultAsync(t => t.Id == entry.Id, cancellationToken).ConfigureAwait(false);
        if (task is null)
        {
            task = new ScheduledTask { Id = entry.Id, TaskType = ScheduledTaskType.Scan, CreatedAt = clock.UtcNow };
            db.ScheduledTasks.Add(task);
        }

        task.Name = entry.Name;
        task.ScanType = entry.ScanType;
        task.Recurrence = entry.Recurrence;
        task.IsEnabled = entry.IsEnabled;
        task.NextRunAt = entry.NextRunAt;
        task.LastRunAt = entry.LastRunAt;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> DeleteAsync(Guid id, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ScheduledTasks.Where(t => t.Id == id && t.TaskType == ScheduledTaskType.Scan).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false) > 0;
    }
}
