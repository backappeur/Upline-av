using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Lecture de l'historique et des rapports d'analyse (lecture seule).</summary>
public sealed class ScanReportReader(IDbContextFactory<UplineDbContext> factory)
{
    public const int MaxFindings = 500;

    public async Task<PagedResult<ScanHistoryItemDto>> ListAsync(int page, int pageSize, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var total = await db.ScanJobs.CountAsync(cancellationToken).ConfigureAwait(false);
        var jobs = await db.ScanJobs.AsNoTracking()
            .OrderByDescending(j => j.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var ids = jobs.Select(j => j.Id).ToList();
        var verdicts = await db.ScanResults.AsNoTracking()
            .Where(r => ids.Contains(r.ScanJobId))
            .Select(r => new { r.ScanJobId, r.Verdict })
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var byJob = verdicts.GroupBy(v => v.ScanJobId).ToDictionary(g => g.Key, g => g.First().Verdict);

        var items = jobs.Select(j => ToHistory(j, byJob.TryGetValue(j.Id, out var v) ? v : null)).ToList();
        return new PagedResult<ScanHistoryItemDto>(items, total, page, pageSize);
    }

    public async Task<ScanReportDto?> GetReportAsync(Guid scanId, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var job = await db.ScanJobs.AsNoTracking().Include(j => j.Targets).FirstOrDefaultAsync(j => j.Id == scanId, cancellationToken).ConfigureAwait(false);
        if (job is null)
        {
            return null;
        }

        var result = await db.ScanResults.AsNoTracking().Where(r => r.ScanJobId == scanId).OrderByDescending(r => r.CreatedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        var findingsTotal = await db.ScannedFiles.CountAsync(f => f.ScanJobId == scanId, cancellationToken).ConfigureAwait(false);
        var files = await db.ScannedFiles.AsNoTracking()
            .Where(f => f.ScanJobId == scanId)
            .OrderByDescending(f => f.Verdict == DetectionStatus.Detected)
            .ThenByDescending(f => f.Verdict == DetectionStatus.Suspicious)
            .ThenBy(f => f.FilePath)
            .Take(MaxFindings)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var fileIds = files.Select(f => f.Id).ToList();
        var threats = await db.ThreatEvents.AsNoTracking()
            .Where(t => t.ScannedFileId != null && fileIds.Contains(t.ScannedFileId.Value))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var threatByFile = threats.GroupBy(t => t.ScannedFileId!.Value).ToDictionary(g => g.Key, g => g.First());

        var findings = files.Select(f =>
        {
            threatByFile.TryGetValue(f.Id, out var threat);
            return new ScanFileFindingDto(
                f.FilePath,
                f.Sha256,
                f.FileSize,
                f.Verdict,
                threat?.ThreatName,
                threat?.Severity ?? ThreatSeverity.Unknown,
                threat?.ConfidenceScore ?? 0,
                threat?.ActionTaken.ToString(),
                (f.Reasons ?? f.ErrorMessage ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries));
        }).ToList();

        return new ScanReportDto(
            ToHistory(job, result?.Verdict),
            job.Targets.Select(t => t.Path).ToList(),
            job.BytesScanned,
            result?.DurationMs ?? 0,
            result?.EnginesUsed ?? string.Empty,
            result?.SignaturesVersion,
            result?.Notes,
            findings,
            findingsTotal);
    }

    private static ScanHistoryItemDto ToHistory(ScanJob j, DetectionStatus? verdict) =>
        new(j.Id, j.ScanType, j.Status, (ScanOrigin)(int)j.Trigger, j.RequestedBy, j.CreatedAt, j.StartedAt, j.CompletedAt, j.FilesScanned, j.ThreatsFound, j.ErrorsCount, verdict);
}

/// <summary>
/// Enregistre en base les versions des contenus de détection effectivement chargés
/// (tables SignatureVersions et YaraRuleSets), pour l'historique et le tableau de bord.
/// </summary>
public sealed partial class DetectionContentRecorder(
    IDbContextFactory<UplineDbContext> factory,
    IDetectionContentProvider content,
    IClock clock,
    ILogger<DetectionContentRecorder> logger) : Runtime.IAgentStartupTask
{
    public string Name => "Enregistrement des contenus de détection";

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var info = content.GetContentInfo();
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var now = clock.UtcNow;

        if (info.SignaturesVersion is { } sigVersion && info.SignaturesSha256 is { } sigSha)
        {
            var existing = await db.SignatureVersions.FirstOrDefaultAsync(s => s.Version == sigVersion && s.Sha256 == sigSha, cancellationToken).ConfigureAwait(false);
            if (existing is null || !existing.IsActive)
            {
                await db.SignatureVersions.Where(s => s.IsActive).ExecuteUpdateAsync(s => s.SetProperty(x => x.IsActive, false), cancellationToken).ConfigureAwait(false);
                if (existing is null)
                {
                    db.SignatureVersions.Add(new SignatureVersion
                    {
                        Version = sigVersion,
                        PublishedAt = info.SignaturesPublishedAt ?? now,
                        InstalledAt = now,
                        SignatureCount = info.SignatureCount,
                        Sha256 = sigSha,
                        IsActive = true,
                    });
                }
                else
                {
                    existing.IsActive = true;
                }

                LogContentRecorded(logger, "signatures", sigVersion);
            }
        }

        if (info.YaraRulesVersion is { } yaraVersion && info.YaraRulesSha256 is { } yaraSha)
        {
            var existing = await db.YaraRuleSets.FirstOrDefaultAsync(y => y.Version == yaraVersion && y.Sha256 == yaraSha, cancellationToken).ConfigureAwait(false);
            if (existing is null || !existing.IsActive)
            {
                await db.YaraRuleSets.Where(y => y.IsActive).ExecuteUpdateAsync(s => s.SetProperty(x => x.IsActive, false), cancellationToken).ConfigureAwait(false);
                if (existing is null)
                {
                    db.YaraRuleSets.Add(new YaraRuleSet
                    {
                        Name = "upline-core",
                        Version = yaraVersion,
                        RuleCount = info.YaraRuleCount,
                        Sha256 = yaraSha,
                        InstalledAt = now,
                        IsActive = true,
                    });
                }
                else
                {
                    existing.IsActive = true;
                }

                LogContentRecorded(logger, "YARA", yaraVersion);
            }
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Contenu de détection {Kind} {Version} enregistré comme actif")]
    private static partial void LogContentRecorded(ILogger logger, string kind, string version);
}
