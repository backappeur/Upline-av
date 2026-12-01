using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Console.Server.Services;

/// <summary>Lectures de l'interface d'administration.</summary>
public sealed class FleetQueries(IDbContextFactory<ConsoleDbContext> factory, ConsoleOptions options, TimeProvider time)
{
    public DateTime Now => time.GetUtcNow().UtcDateTime;

    public async Task<List<DeviceRowDto>> GetDevicesAsync(ConsoleDbContext db, Guid? onlyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(db);
        var query = db.Devices.AsNoTracking().Include(d => d.Group).ThenInclude(g => g!.Policy).AsQueryable();
        if (onlyId is { } id)
        {
            query = query.Where(d => d.Id == id);
        }

        var devices = await query.ToListAsync(cancellationToken);
        var ids = devices.Select(d => d.Id).ToList();
        var threats = await db.Threats.AsNoTracking().Where(t => ids.Contains(t.DeviceId) && t.Status == Detection.Contracts.DetectionStatus.Detected && t.ActionTaken == "None")
            .GroupBy(t => t.DeviceId).Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.Count, cancellationToken);
        var now = Now;
        return devices.Select(d => ToRow(d, threats.GetValueOrDefault(d.Id), now)).OrderBy(r => r.MachineName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public DeviceRowDto ToRow(Device d, int activeThreats, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(d);
        var (health, reasons) = DeviceHealthRules.Evaluate(d, activeThreats, options, now);
        var policy = d.Group?.Policy;
        return new DeviceRowDto(
            d.Id, d.MachineName, d.GroupId, d.Group?.Name, health, reasons, d.LastSeenAt, d.AgentVersion, d.OsName, d.OsVersion,
            d.ProtectionLevel, d.RealtimeEnabled, d.SignaturesVersion, d.SignaturesPublishedAt, activeThreats, d.ThreatsTotal, d.QuarantineCount,
            d.LastScanAt, d.ScanRunning, policy?.Name, policy?.Revision,
            policy is not null && d.AppliedPolicyId == policy.Id ? d.AppliedPolicyRevision : null,
            d.PolicyHasErrors, d.EnrolledAt, d.LastAddress);
    }

    public static ThreatDto ToDto(DeviceThreat t, string machineName) =>
        new(t.Id, t.DeviceId, machineName, t.DetectedAt, t.ThreatName, t.Category, t.Severity, t.Status, t.FilePath, t.ConfidenceScore, t.ActionTaken, DeviceHealthRules.IsActive(t));

    public static CommandDto ToDto(ConsoleCommand c, string machineName) =>
        new(c.Id, c.DeviceId, machineName, c.Command, c.Target, c.Status, c.CreatedBy, c.CreatedAt, c.ExpiresAt, c.SentAt, c.CompletedAt, c.ResultCode, c.ResultMessage);

    public async Task<OverviewDto> GetOverviewAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var rows = await GetDevicesAsync(db, null, cancellationToken);
        var active = rows.Where(r => r.Health != DeviceHealth.Revoked).ToList();
        var now = Now;
        var since = now.AddDays(-14);

        var names = active.ToDictionary(r => r.Id, r => r.MachineName);
        var recentThreats = await db.Threats.AsNoTracking().Where(t => t.DetectedAt >= since).OrderByDescending(t => t.DetectedAt).ToListAsync(cancellationToken);
        var recentCommands = await db.Commands.AsNoTracking().OrderByDescending(c => c.CreatedAt).Take(8).ToListAsync(cancellationToken);
        var pending = await db.Commands.CountAsync(c => c.Status == ManagementCommandStatus.Pending || c.Status == ManagementCommandStatus.Sent, cancellationToken);

        var perDay = Enumerable.Range(0, 14)
            .Select(i => DateOnly.FromDateTime(now.Date.AddDays(-13 + i)))
            .Select(day => new DayCountDto(day, recentThreats.Count(t => DateOnly.FromDateTime(t.DetectedAt) == day && t.Status != Detection.Contracts.DetectionStatus.Clean)))
            .ToList();

        var online = active.Count(r => r.Health != DeviceHealth.Offline);
        return new OverviewDto(
            options.ConsoleName,
            active.Count,
            online,
            active.Count - online,
            active.Count(r => r.Health == DeviceHealth.Ok),
            active.Count(r => r.Health == DeviceHealth.Attention),
            active.Count(r => r.Health == DeviceHealth.Threat),
            active.Count(r => r.RealtimeEnabled && r.Health != DeviceHealth.Offline),
            active.Count(r => r.LastSeenAt is not null && !r.Reasons.Contains(DeviceHealthRules.ReasonSignaturesOutdated)),
            active.Sum(r => r.ActiveThreats),
            recentThreats.Count(t => t.DetectedAt >= now.AddDays(-7) && t.Status != Detection.Contracts.DetectionStatus.Clean),
            active.Sum(r => r.QuarantineCount),
            pending,
            Count(active.Where(r => r.SignaturesVersion is not null).Select(r => r.SignaturesVersion!)),
            Count(active.Select(r => r.AgentVersion).Where(v => v.Length > 0)),
            Count(active.SelectMany(r => r.Reasons)),
            perDay,
            recentThreats.Take(8).Select(t => ToDto(t, names.GetValueOrDefault(t.DeviceId, "?"))).ToList(),
            recentCommands.Select(c => ToDto(c, names.GetValueOrDefault(c.DeviceId, "?"))).ToList(),
            active.Where(r => r.Health is DeviceHealth.Threat or DeviceHealth.Offline).OrderByDescending(r => r.Health == DeviceHealth.Threat).ThenBy(r => r.MachineName, StringComparer.OrdinalIgnoreCase).Take(8).ToList());
    }

    private static List<CountDto> Count(IEnumerable<string> values) =>
        values.GroupBy(v => v, StringComparer.Ordinal).Select(g => new CountDto(g.Key, g.Count())).OrderByDescending(c => c.Count).ThenBy(c => c.Label, StringComparer.Ordinal).ToList();
}
