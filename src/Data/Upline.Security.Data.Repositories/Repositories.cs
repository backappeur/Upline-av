using Microsoft.EntityFrameworkCore;
using Upline.Security.Common;
using Upline.Security.Contracts.Logging;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Data.Repositories;

public sealed record ActivityLogQuery(
    DateTime? FromUtc,
    DateTime? ToUtc,
    LogCategory? Category,
    LogLevelKind? MinimumLevel,
    string? Search,
    int Page,
    int PageSize);

public interface IActivityLogRepository
{
    Task AddAsync(ActivityLog entry, CancellationToken cancellationToken);

    Task<(IReadOnlyList<ActivityLog> Items, int TotalCount)> QueryAsync(ActivityLogQuery query, CancellationToken cancellationToken);

    Task<IReadOnlyList<ActivityLog>> GetRecentAsync(int count, CancellationToken cancellationToken);
}

public interface IAuditLogRepository
{
    Task AddAsync(AuditLog entry, CancellationToken cancellationToken);

    Task<IReadOnlyList<AuditLog>> GetRecentAsync(int count, CancellationToken cancellationToken);
}

public interface ISettingsRepository
{
    Task<IReadOnlyDictionary<string, string>> GetAllAsync(CancellationToken cancellationToken);

    /// <summary>Écrit le paramètre et l'entrée d'audit dans une même transaction.</summary>
    Task UpsertAsync(string key, string value, string changedBy, AuditLog audit, CancellationToken cancellationToken);
}

public interface IEngineStateRepository
{
    Task UpsertAsync(EngineState state, CancellationToken cancellationToken);

    Task<IReadOnlyList<EngineState>> GetAllAsync(CancellationToken cancellationToken);

    Task AddErrorAsync(EngineError error, CancellationToken cancellationToken);
}

public interface IDashboardRepository
{
    Task<ScanJob?> GetLastScanAsync(CancellationToken cancellationToken);

    Task<int> CountThreatsAsync(CancellationToken cancellationToken);

    Task<SignatureVersion?> GetActiveSignatureVersionAsync(CancellationToken cancellationToken);

    Task<(IReadOnlyList<ThreatEvent> Items, int TotalCount)> GetThreatsAsync(int page, int pageSize, CancellationToken cancellationToken);

    Task<IReadOnlyList<QuarantineItemRecord>> GetQuarantineItemsAsync(CancellationToken cancellationToken);

    Task<ScanJob?> GetScanAsync(Guid scanId, CancellationToken cancellationToken);
}

public interface IDatabaseHealthProbe
{
    Task<(bool IsAvailable, string? LastMigration, int PendingMigrations, string Message)> ProbeAsync(CancellationToken cancellationToken);
}

internal sealed class ActivityLogRepository(IDbContextFactory<UplineDbContext> factory) : IActivityLogRepository
{
    public async Task AddAsync(ActivityLog entry, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        db.ActivityLogs.Add(entry);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<(IReadOnlyList<ActivityLog> Items, int TotalCount)> QueryAsync(ActivityLogQuery query, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var q = db.ActivityLogs.AsNoTracking();

        if (query.FromUtc is { } from)
        {
            q = q.Where(x => x.Timestamp >= from);
        }

        if (query.ToUtc is { } to)
        {
            q = q.Where(x => x.Timestamp <= to);
        }

        if (query.Category is { } category)
        {
            q = q.Where(x => x.Category == category);
        }

        if (query.MinimumLevel is { } minimum)
        {
            var levels = Enum.GetValues<LogLevelKind>().Where(l => l >= minimum).ToList();
            q = q.Where(x => levels.Contains(x.Level));
        }

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            // Paramétré par EF Core : aucune injection SQL possible.
            var pattern = $"%{EscapeLike(query.Search.Trim())}%";
            q = q.Where(x => EF.Functions.Like(x.Message, pattern, "\\") || EF.Functions.Like(x.EventType, pattern, "\\"));
        }

        var total = await q.CountAsync(cancellationToken).ConfigureAwait(false);
        var items = await q
            .OrderByDescending(x => x.Timestamp)
            .ThenByDescending(x => x.Id)
            .Skip((query.Page - 1) * query.PageSize)
            .Take(query.PageSize)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return (items, total);
    }

    public async Task<IReadOnlyList<ActivityLog>> GetRecentAsync(int count, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ActivityLogs.AsNoTracking()
            .OrderByDescending(x => x.Timestamp)
            .ThenByDescending(x => x.Id)
            .Take(count)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("%", "\\%", StringComparison.Ordinal)
             .Replace("_", "\\_", StringComparison.Ordinal);
}

internal sealed class AuditLogRepository(IDbContextFactory<UplineDbContext> factory) : IAuditLogRepository
{
    public async Task AddAsync(AuditLog entry, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        db.AuditLogs.Add(entry);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<AuditLog>> GetRecentAsync(int count, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.AuditLogs.AsNoTracking()
            .OrderByDescending(x => x.Timestamp)
            .Take(count)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
    }
}

internal sealed class SettingsRepository(IDbContextFactory<UplineDbContext> factory, IClock clock) : ISettingsRepository
{
    public async Task<IReadOnlyDictionary<string, string>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.AppSettings.AsNoTracking()
            .ToDictionaryAsync(x => x.Key, x => x.Value, StringComparer.Ordinal, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task UpsertAsync(string key, string value, string changedBy, AuditLog audit, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        var setting = await db.AppSettings.SingleOrDefaultAsync(x => x.Key == key, cancellationToken).ConfigureAwait(false);
        if (setting is null)
        {
            setting = new AppSetting { Key = key };
            db.AppSettings.Add(setting);
        }

        setting.Value = value;
        setting.UpdatedAt = clock.UtcNow;
        setting.UpdatedBy = changedBy;
        db.AuditLogs.Add(audit);

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class EngineStateRepository(IDbContextFactory<UplineDbContext> factory) : IEngineStateRepository
{
    public async Task UpsertAsync(EngineState state, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var existing = await db.EngineStates.SingleOrDefaultAsync(x => x.ModuleId == state.ModuleId, cancellationToken).ConfigureAwait(false);
        if (existing is null)
        {
            db.EngineStates.Add(state);
        }
        else
        {
            existing.Version = state.Version;
            existing.Status = state.Status;
            existing.Message = state.Message;
            existing.CheckedAt = state.CheckedAt;
            existing.LastHealthyAt = state.LastHealthyAt ?? existing.LastHealthyAt;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<EngineState>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.EngineStates.AsNoTracking().OrderBy(x => x.ModuleId).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task AddErrorAsync(EngineError error, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        db.EngineErrors.Add(error);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class DashboardRepository(IDbContextFactory<UplineDbContext> factory) : IDashboardRepository
{
    public async Task<ScanJob?> GetLastScanAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ScanJobs.AsNoTracking().OrderByDescending(x => x.CreatedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<int> CountThreatsAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ThreatEvents.CountAsync(x => x.Status == DetectionStatus.Detected, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SignatureVersion?> GetActiveSignatureVersionAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.SignatureVersions.AsNoTracking()
            .Where(x => x.IsActive)
            .OrderByDescending(x => x.InstalledAt)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<(IReadOnlyList<ThreatEvent> Items, int TotalCount)> GetThreatsAsync(int page, int pageSize, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var total = await db.ThreatEvents.CountAsync(cancellationToken).ConfigureAwait(false);
        var items = await db.ThreatEvents.AsNoTracking()
            .OrderByDescending(x => x.DetectedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return (items, total);
    }

    public async Task<IReadOnlyList<QuarantineItemRecord>> GetQuarantineItemsAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.QuarantineItems.AsNoTracking().OrderByDescending(x => x.CreatedAt).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<ScanJob?> GetScanAsync(Guid scanId, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ScanJobs.AsNoTracking().SingleOrDefaultAsync(x => x.Id == scanId, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class DatabaseHealthProbe(IDbContextFactory<UplineDbContext> factory) : IDatabaseHealthProbe
{
    public async Task<(bool IsAvailable, string? LastMigration, int PendingMigrations, string Message)> ProbeAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
            if (!await db.Database.CanConnectAsync(cancellationToken).ConfigureAwait(false))
            {
                return (false, null, 0, "Connexion à la base impossible.");
            }

            var applied = (await db.Database.GetAppliedMigrationsAsync(cancellationToken).ConfigureAwait(false)).ToList();
            var pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken).ConfigureAwait(false)).Count();
            var last = applied.Count > 0 ? applied[^1] : null;
            return pending == 0
                ? (true, last, 0, "Base SQLite opérationnelle.")
                : (true, last, pending, $"{pending} migration(s) en attente.");
        }
#pragma warning disable CA1031 // La sonde de santé ne doit jamais faire tomber le service.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return (false, null, 0, $"Base indisponible : {ex.Message}");
        }
    }
}
