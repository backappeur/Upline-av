using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;
using Upline.Security.Scanner.FileSystem;

namespace Upline.Security.Scanner.Core;

/// <summary>
/// Orchestrateur des analyses à la demande et planifiées. Une seule analyse à la fois ; les
/// fichiers sont lus par des fils de priorité basse dont le nombre dépend de la limite CPU.
/// Une détection confirmée peut être mise en quarantaine (réglable) ; un soupçon n'entraîne
/// jamais d'action automatique, et aucun fichier n'est jamais supprimé automatiquement.
/// </summary>
public sealed partial class ScanService(
    IFileAnalyzer analyzer,
    IScanStore store,
    IScanSettingsProvider settings,
    IScanEventSink events,
    IEnumerable<IQuarantineService> quarantine,
    IEnumerable<IDetectionEngine> engines,
    ScanEnvironment environment,
    IClock clock,
    ILogger<ScanService> logger) : IScanService, ISecurityModule, IAsyncDisposable
{
    public const string Id = "scanner.core";
    private static readonly TimeSpan ProgressInterval = TimeSpan.FromMilliseconds(500);

    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<Guid, ScanProgress> _finished = new();
    private RunningScan? _running;

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Scanning;

    public ScanProgress? Current => _running is { } running && running.ScanId != Guid.Empty ? running.Snapshot() : null;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        var running = _running;
        if (running is not null)
        {
            await running.Cts.CancelAsync().ConfigureAwait(false);
            await running.Completion.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken).ConfigureAwait(false);
        }
    }

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var running = _running;
        var message = running is null ? "Prêt : aucune analyse en cours." : $"Analyse {running.Request.ScanType} en cours ({running.FilesScanned} fichiers).";
        return Task.FromResult(new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, message));
    }

    public async Task<ScanProgress> StartAsync(ScanRequest request, string requestedBy, ScanOrigin origin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        lock (_gate)
        {
            if (_running is not null)
            {
                throw new UplineValidationException("Une analyse est déjà en cours. Attendez sa fin ou annulez-la.");
            }

            _running = RunningScan.Placeholder;
        }

        try
        {
            var snapshot = await settings.GetAsync(request.ScanType, cancellationToken).ConfigureAwait(false);
            var now = clock.UtcNow;
            var scanId = await store.CreateJobAsync(request, origin, requestedBy, now, cancellationToken).ConfigureAwait(false);
            var running = new RunningScan(scanId, request, snapshot, now);
            lock (_gate)
            {
                _running = running;
            }

            running.Completion = Task.Run(() => RunAsync(running), CancellationToken.None);
            return running.Snapshot();
        }
        catch
        {
            lock (_gate)
            {
                _running = null;
            }

            throw;
        }
    }

    public async Task<bool> CancelAsync(Guid scanId, CancellationToken cancellationToken)
    {
        var running = _running;
        if (running is null || running.ScanId != scanId)
        {
            return false;
        }

        await running.Cts.CancelAsync().ConfigureAwait(false);
        return true;
    }

    public Task<ScanProgress?> GetProgressAsync(Guid scanId, CancellationToken cancellationToken)
    {
        var running = _running;
        if (running is not null && running.ScanId == scanId)
        {
            return Task.FromResult<ScanProgress?>(running.Snapshot());
        }

        return Task.FromResult(_finished.TryGetValue(scanId, out var done) ? done : null);
    }

    /// <summary>Attend la fin de l'analyse en cours (tests, arrêt du service).</summary>
    public Task WaitForCurrentAsync() => _running?.Completion ?? Task.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await ShutdownAsync(CancellationToken.None).ConfigureAwait(false);
    }

    private async Task RunAsync(RunningScan scan)
    {
        var token = scan.Cts.Token;
        var watch = Stopwatch.StartNew();
        string? failure = null;
        try
        {
            await store.MarkRunningAsync(scan.ScanId, scan.StartedAt, CancellationToken.None).ConfigureAwait(false);
            scan.Status = ScanStatus.Running;
            await events.OnStartedAsync(scan.Snapshot(), CancellationToken.None).ConfigureAwait(false);
            LogStarted(logger, scan.ScanId, scan.Request.ScanType);

            var plan = ScanPlanner.Plan(scan.Request.ScanType, scan.Request.Targets);
            var exclusions = new ScanExclusions(scan.Settings.ExcludedPaths.Concat(environment.ProtectedPaths), scan.Settings.ExcludedExtensions);
            var workers = Math.Clamp((int)Math.Round(Environment.ProcessorCount * scan.Settings.MaxCpuPercent / 100d), 1, 8);
            var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(256) { SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });

            using var progressTimer = new PeriodicTimer(ProgressInterval);
            var reporter = ReportProgressAsync(scan, progressTimer, token);
            var consumers = Enumerable.Range(0, workers).Select(_ => StartWorker(scan, channel.Reader, token)).ToList();

            try
            {
                foreach (var entry in FileEnumerator.Enumerate(plan.Roots, exclusions, plan.MaxDepth, token, reportMissingRoots: scan.Request.Targets is { Count: > 0 }))
                {
                    if (entry.IsError)
                    {
                        scan.AddError();
                        await RecordErrorAsync(scan, entry.Path, entry.Error!).ConfigureAwait(false);
                        continue;
                    }

                    await channel.Writer.WriteAsync(entry.Path, token).ConfigureAwait(false);
                }
            }
            finally
            {
                channel.Writer.TryComplete();
                await Task.WhenAll(consumers).ConfigureAwait(false);
                progressTimer.Dispose();
                await reporter.ConfigureAwait(false);
            }

            scan.Status = token.IsCancellationRequested ? ScanStatus.Cancelled
                : scan.ErrorsCount > 0 ? ScanStatus.CompletedWithWarnings
                : ScanStatus.Completed;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            scan.Status = ScanStatus.Cancelled;
        }
        catch (Exception ex)
        {
            failure = ex.Message;
            scan.Status = ScanStatus.Failed;
            LogFailed(logger, scan.ScanId, ex);
        }

        watch.Stop();
        var completion = new ScanCompletion(
            scan.Status,
            OverallVerdict(scan),
            scan.FilesScanned,
            scan.ThreatsFound,
            scan.SuspiciousFound,
            scan.ErrorsCount,
            scan.BytesScanned,
            watch.ElapsedMilliseconds,
            string.Join(", ", engines.Select(e => $"{e.EngineId} {e.EngineVersion.ToString(3)}")),
            failure ?? (scan.Status == ScanStatus.Cancelled ? "Analyse annulée : les fichiers restants n'ont pas été analysés." : null),
            clock.UtcNow);

        try
        {
            await store.CompleteAsync(scan.ScanId, completion, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogFailed(logger, scan.ScanId, ex);
        }

        var final = scan.Snapshot() with { CurrentTarget = null };
        _finished[scan.ScanId] = final;
        lock (_gate)
        {
            _running = null;
        }

        await events.OnCompletedAsync(final, completion, CancellationToken.None).ConfigureAwait(false);
        LogCompleted(logger, scan.ScanId, scan.Status, scan.FilesScanned, scan.ThreatsFound, scan.SuspiciousFound, scan.ErrorsCount);
        scan.Cts.Dispose();
    }

    /// <summary>Fil de travail dédié, de priorité basse, pour ne pas pénaliser l'utilisateur.</summary>
    private Task StartWorker(RunningScan scan, ChannelReader<string> reader, CancellationToken token)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                WorkerLoopAsync(scan, reader, token).GetAwaiter().GetResult();
                done.SetResult();
            }
            catch (OperationCanceledException)
            {
                done.SetResult();
            }
            catch (Exception ex)
            {
                done.SetException(ex);
            }
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = "UPLINE scan worker",
        };
        thread.Start();
        return done.Task;
    }

    private async Task WorkerLoopAsync(RunningScan scan, ChannelReader<string> reader, CancellationToken token)
    {
        while (await reader.WaitToReadAsync(token).ConfigureAwait(false))
        {
            while (reader.TryRead(out var path))
            {
                token.ThrowIfCancellationRequested();
                scan.CurrentTarget = path;
                await ScanOneAsync(scan, path, token).ConfigureAwait(false);
            }
        }
    }

    private async Task ScanOneAsync(RunningScan scan, string path, CancellationToken token)
    {
        long size;
        try
        {
            size = new FileInfo(path).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            scan.AddError();
            await RecordErrorAsync(scan, path, DetectionLimits.Describe(ex)).ConfigureAwait(false);
            return;
        }

        if (size > scan.Settings.MaxFileSizeBytes)
        {
            // Non analysé : compté comme avertissement, jamais comme sain.
            scan.AddError();
            await RecordVerdictAsync(scan, new FileVerdict(path, null, size, DetectionStatus.Inconclusive, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0,
                [$"Non analysé : taille supérieure à la limite de {scan.Settings.MaxFileSizeBytes / (1024 * 1024)} Mo."], [], clock.UtcNow)).ConfigureAwait(false);
            return;
        }

        var verdict = await analyzer.AnalyzeFileAsync(scan.ScanId, path, token).ConfigureAwait(false);
        if (verdict.Sha256 is { } hash && scan.Settings.ExcludedHashes.Contains(hash))
        {
            scan.AddScanned(size);
            return;
        }

        scan.AddScanned(verdict.FileSize);
        switch (verdict.Status)
        {
            case DetectionStatus.Clean:
                return;
            case DetectionStatus.Detected:
                scan.AddThreat();
                break;
            case DetectionStatus.Suspicious:
                scan.AddSuspicious();
                break;
            default:
                scan.AddError();
                break;
        }

        await RecordVerdictAsync(scan, verdict).ConfigureAwait(false);
    }

    private async Task RecordVerdictAsync(RunningScan scan, FileVerdict verdict)
    {
        var fileId = await store.RecordFileAsync(scan.ScanId, verdict, CancellationToken.None).ConfigureAwait(false);
        if (!verdict.IsThreat)
        {
            return;
        }

        var threatId = await store.RecordThreatAsync(scan.ScanId, fileId, verdict, CancellationToken.None).ConfigureAwait(false);
        var response = ThreatResponse.None;
        Guid? quarantineId = null;
        var service = quarantine.FirstOrDefault();
        if (verdict.Status == DetectionStatus.Detected && scan.Settings.AutoQuarantine && service is not null && verdict.Sha256 is not null)
        {
            try
            {
                var item = await service.IsolateAsync(new QuarantineIsolationRequest(verdict.FilePath, verdict.Sha256, verdict.ThreatName!, threatId), CancellationToken.None).ConfigureAwait(false);
                response = item.Status == QuarantineStatus.Isolated ? ThreatResponse.Quarantined : ThreatResponse.QuarantineFailed;
                quarantineId = item.Id;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UplineException or InvalidOperationException)
            {
                response = ThreatResponse.QuarantineFailed;
                LogQuarantineFailed(logger, verdict.FilePath, ex);
            }

            await store.SetThreatResponseAsync(threatId, response, CancellationToken.None).ConfigureAwait(false);
        }

        await events.OnThreatAsync(new ThreatFound(scan.ScanId, threatId, verdict, response, quarantineId), CancellationToken.None).ConfigureAwait(false);
    }

    private Task<Guid> RecordErrorAsync(RunningScan scan, string path, string error) =>
        store.RecordFileAsync(scan.ScanId, new FileVerdict(path, null, 0, DetectionStatus.Error, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, [error], [], clock.UtcNow), CancellationToken.None);

    private async Task ReportProgressAsync(RunningScan scan, PeriodicTimer timer, CancellationToken token)
    {
        try
        {
            while (await timer.WaitForNextTickAsync(CancellationToken.None).ConfigureAwait(false))
            {
                var snapshot = scan.Snapshot();
                await events.OnProgressAsync(snapshot, CancellationToken.None).ConfigureAwait(false);
                await store.UpdateCountersAsync(scan.ScanId, snapshot, CancellationToken.None).ConfigureAwait(false);
                if (token.IsCancellationRequested)
                {
                    break;
                }
            }
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static DetectionStatus OverallVerdict(RunningScan scan) =>
        scan.ThreatsFound > 0 ? DetectionStatus.Detected
        : scan.SuspiciousFound > 0 ? DetectionStatus.Suspicious
        : scan.Status is ScanStatus.Failed ? DetectionStatus.Error
        : scan.Status is ScanStatus.Cancelled || scan.ErrorsCount > 0 ? DetectionStatus.Inconclusive
        : DetectionStatus.Clean;

    [LoggerMessage(Level = LogLevel.Information, Message = "Analyse {ScanId} ({Type}) démarrée")]
    private static partial void LogStarted(ILogger logger, Guid scanId, ScanType type);

    [LoggerMessage(Level = LogLevel.Information, Message = "Analyse {ScanId} terminée : {Status}, {Files} fichiers, {Threats} menaces, {Suspicious} soupçons, {Errors} avertissements")]
    private static partial void LogCompleted(ILogger logger, Guid scanId, ScanStatus status, long files, int threats, int suspicious, int errors);

    [LoggerMessage(Level = LogLevel.Error, Message = "Analyse {ScanId} en échec")]
    private static partial void LogFailed(ILogger logger, Guid scanId, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Mise en quarantaine impossible : {Path}")]
    private static partial void LogQuarantineFailed(ILogger logger, string path, Exception exception);

    private sealed class RunningScan
    {
        private long _files;
        private long _bytes;
        private int _threats;
        private int _suspicious;
        private int _errors;

        public RunningScan(Guid scanId, ScanRequest request, ScanSettingsSnapshot settings, DateTime startedAt)
        {
            ScanId = scanId;
            Request = request;
            Settings = settings;
            StartedAt = startedAt;
        }

        public static RunningScan Placeholder { get; } = new(Guid.Empty, new ScanRequest(ScanType.Quick), ScanSettingsSnapshot.Default, DateTime.UnixEpoch);

        public Guid ScanId { get; }

        public ScanRequest Request { get; }

        public ScanSettingsSnapshot Settings { get; }

        public DateTime StartedAt { get; }

        public CancellationTokenSource Cts { get; } = new();

        public Task Completion { get; set; } = Task.CompletedTask;

        public volatile ScanStatus Status = ScanStatus.Queued;

        public volatile string? CurrentTarget;

        public long FilesScanned => Interlocked.Read(ref _files);

        public long BytesScanned => Interlocked.Read(ref _bytes);

        public int ThreatsFound => Volatile.Read(ref _threats);

        public int SuspiciousFound => Volatile.Read(ref _suspicious);

        public int ErrorsCount => Volatile.Read(ref _errors);

        public void AddScanned(long bytes)
        {
            Interlocked.Increment(ref _files);
            Interlocked.Add(ref _bytes, bytes);
        }

        public void AddThreat() => Interlocked.Increment(ref _threats);

        public void AddSuspicious() => Interlocked.Increment(ref _suspicious);

        public void AddError() => Interlocked.Increment(ref _errors);

        public ScanProgress Snapshot() =>
            new(ScanId, Status, FilesScanned, ThreatsFound, ErrorsCount, CurrentTarget, DateTime.UtcNow, Request.ScanType, StartedAt, SuspiciousFound, BytesScanned);
    }
}

/// <summary>Chemins que le scanner ne parcourt jamais (quarantaine, données de l'agent).</summary>
public sealed record ScanEnvironment(IReadOnlyList<string> ProtectedPaths);
