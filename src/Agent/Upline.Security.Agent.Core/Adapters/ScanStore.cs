using Microsoft.EntityFrameworkCore;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;
using Upline.Security.Scanner.Core;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Persistance SQLite des analyses, menaces et résultats par moteur.</summary>
public sealed class ScanStore(IDbContextFactory<UplineDbContext> factory, IDetectionContentProvider content) : IScanStore
{
    private const int MaxText = 4000;

    public async Task<Guid> CreateJobAsync(ScanRequest request, ScanOrigin origin, string requestedBy, DateTime createdAt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var job = new ScanJob
        {
            ScanType = request.ScanType,
            Status = ScanStatus.Queued,
            Trigger = (ScanTrigger)(int)origin,
            RequestedBy = Truncate(requestedBy, 256) ?? string.Empty,
            CreatedAt = createdAt,
        };
        foreach (var target in request.Targets ?? [])
        {
            job.Targets.Add(new ScanTarget { Path = target, Kind = File.Exists(target) ? ScanTargetKind.File : ScanTargetKind.Directory });
        }

        db.ScanJobs.Add(job);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return job.Id;
    }

    public async Task MarkRunningAsync(Guid scanId, DateTime startedAt, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.ScanJobs.Where(j => j.Id == scanId)
            .ExecuteUpdateAsync(s => s.SetProperty(j => j.Status, ScanStatus.Running).SetProperty(j => j.StartedAt, startedAt), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<Guid> RecordFileAsync(Guid scanId, FileVerdict verdict, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(verdict);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var file = new ScannedFile
        {
            ScanJobId = scanId,
            FilePath = verdict.FilePath,
            Sha256 = verdict.Sha256,
            FileSize = verdict.FileSize,
            Verdict = verdict.Status,
            ErrorMessage = verdict.Status is DetectionStatus.Error or DetectionStatus.Inconclusive ? Truncate(verdict.Reasons.Count > 0 ? verdict.Reasons[0] : null, MaxText) : null,
            Reasons = Truncate(string.Join('\n', verdict.Reasons), MaxText),
            ScannedAt = verdict.AnalyzedAt,
        };
        foreach (var engine in verdict.Engines)
        {
            file.EngineResults.Add(new DetectionEngineResult
            {
                EngineId = engine.EngineId,
                EngineVersion = engine.EngineVersion,
                Status = engine.Result.Status,
                ThreatName = engine.Result.ThreatName,
                ThreatCategory = engine.Result.ThreatCategory,
                ConfidenceScore = engine.Result.ConfidenceScore,
                Severity = engine.Result.Severity,
                Explanation = Truncate(engine.Result.Explanation, MaxText)!,
                AnalyzedAt = engine.Result.AnalyzedAt,
            });
        }

        db.ScannedFiles.Add(file);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return file.Id;
    }

    public async Task<Guid> RecordThreatAsync(Guid scanId, Guid scannedFileId, FileVerdict verdict, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(verdict);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var threat = new ThreatEvent
        {
            ScanJobId = scanId,
            ScannedFileId = scannedFileId,
            ThreatName = verdict.ThreatName ?? "Inconnu",
            Category = verdict.Category,
            Severity = verdict.Severity,
            Status = verdict.Status,
            ConfidenceScore = verdict.ConfidenceScore,
            FilePath = verdict.FilePath,
            Sha256 = verdict.Sha256,
            Source = ThreatSource.Scan,
            ActionTaken = ThreatAction.None,
            DetectedAt = verdict.AnalyzedAt,
        };
        db.ThreatEvents.Add(threat);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return threat.Id;
    }

    public async Task SetThreatResponseAsync(Guid threatId, ThreatResponse response, CancellationToken cancellationToken)
    {
        var action = response == ThreatResponse.Quarantined ? ThreatAction.Quarantined : ThreatAction.None;
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.ThreatEvents.Where(t => t.Id == threatId)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ActionTaken, action), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task UpdateCountersAsync(Guid scanId, ScanProgress progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(progress);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.ScanJobs.Where(j => j.Id == scanId)
            .ExecuteUpdateAsync(
                s => s.SetProperty(j => j.FilesScanned, progress.FilesScanned)
                    .SetProperty(j => j.ThreatsFound, progress.ThreatsFound)
                    .SetProperty(j => j.SuspiciousFound, progress.SuspiciousFound)
                    .SetProperty(j => j.ErrorsCount, progress.ErrorsCount)
                    .SetProperty(j => j.BytesScanned, progress.BytesScanned),
                cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task CompleteAsync(Guid scanId, ScanCompletion completion, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(completion);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var job = await db.ScanJobs.FirstAsync(j => j.Id == scanId, cancellationToken).ConfigureAwait(false);
        job.Status = completion.Status;
        job.CompletedAt = completion.CompletedAt;
        job.FilesScanned = completion.FilesScanned;
        job.ThreatsFound = completion.ThreatsFound;
        job.SuspiciousFound = completion.SuspiciousFound;
        job.ErrorsCount = completion.ErrorsCount;
        job.BytesScanned = completion.BytesScanned;
        db.ScanResults.Add(new ScanResult
        {
            ScanJobId = scanId,
            Verdict = completion.Verdict,
            TotalBytes = completion.BytesScanned,
            DurationMs = completion.DurationMs,
            EnginesUsed = Truncate(completion.EnginesUsed, MaxText)!,
            Notes = Truncate(completion.Notes, MaxText),
            SignaturesVersion = content.GetContentInfo().SignaturesVersion,
            CreatedAt = completion.CompletedAt,
        });
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    private static string? Truncate(string? value, int max) => value is null || value.Length <= max ? value : value[..(max - 1)] + "…";
}
