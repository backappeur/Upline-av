using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Protection.Realtime;

/// <summary>
/// Protection en temps réel en mode utilisateur (V3.0).
/// <list type="bullet">
/// <item>Création, modification et renommage de fichiers : surveillance des dossiers à risque
/// (FileSystemWatcher), analyse après stabilisation de l'écriture.</item>
/// <item>Exécutions : chaque démarrage de processus est observé (WMI) et son image analysée
/// immédiatement ; si elle est détectée, le processus est arrêté puis le fichier isolé.</item>
/// <item>Détection confirmée : quarantaine chiffrée immédiate (réglable). Un soupçon est signalé,
/// jamais isolé ; aucun fichier n'est jamais supprimé.</item>
/// </list>
/// Limites assumées et affichées : sans pilote minifiltre noyau, l'analyse a lieu juste après
/// l'écriture ou le démarrage et ne peut pas bloquer l'opération à l'avance. Microsoft Defender
/// doit rester activé.
/// </summary>
public sealed partial class RealtimeProtectionService(
    IFileAnalyzer analyzer,
    IEnumerable<IQuarantineService> quarantine,
    IRealtimeSettingsStore settingsStore,
    IRealtimeStore store,
    IRealtimeEventSink events,
    IProcessStartSource processes,
    RealtimeEnvironment environment,
    IEnumerable<IDetectionContentProvider> content,
    IClock clock,
    ILogger<RealtimeProtectionService> logger) : IRealtimeProtection, ISecurityModule, IAsyncDisposable
{
    public const string Id = "protection.realtime";

    private const int MaxPending = 20_000;
    private const int MaxCacheEntries = 50_000;
    private const int MaxAttempts = 6;
    private const int WorkerCount = 2;
    private static readonly TimeSpan SchedulerTick = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan SettingsRefresh = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan OverflowWindow = TimeSpan.FromMinutes(5);
    private static readonly StringComparer PathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly ConcurrentDictionary<string, PendingFile> _pending = new(PathComparer);
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(PathComparer);
    private readonly ConcurrentDictionary<Guid, (RealtimeTrigger Trigger, string? Process)> _triggers = new();
    private readonly Guid _sessionId = Guid.CreateVersion7();
    private readonly IQuarantineService? _quarantine = quarantine.FirstOrDefault();
    private readonly IDetectionContentProvider? _content = content.FirstOrDefault();

    private RealtimeSettingsSnapshot _settings = RealtimeSettingsSnapshot.Default;
    private List<WatchedRoot> _roots = [];
    private Channel<PendingFile>? _queue;
    private CancellationTokenSource? _cts;
    private List<Task> _tasks = [];
    private volatile RealtimeState _state = RealtimeState.Disabled;
    private volatile string _executionMessage = "Protection désactivée.";
    private volatile bool _executionActive;
    private DateTime? _activeSince;
    private long _analyzed;
    private int _threats;
    private int _suspicious;
    private int _notAnalyzed;
    private long _dropped;
    private long _lastAnalysisTicks;
    private long _lastOverflowTicks;
    private long _lastOverflowWarningTicks;

    public string ModuleId => Id;

    public string Version => "3.0.0";

    public ModuleCategory Category => ModuleCategory.Protection;

    public RealtimeState State => _state;

    /// <summary>Nombre de fichiers en attente d'analyse (tests, supervision).</summary>
    public int QueueLength => _pending.Count + (_queue?.Reader.CanCount == true ? _queue.Reader.Count : 0);

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _settings = await settingsStore.GetAsync(cancellationToken).ConfigureAwait(false);
            if (_settings.Settings.Enabled)
            {
                StartCore();
            }
        }
        finally
        {
            _lifecycle.Release();
        }

        LogStateChanged(logger, _state);
    }

    public async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Idempotent : le conteneur peut libérer l'instance une fois par interface exposée.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        await ShutdownAsync(CancellationToken.None).ConfigureAwait(false);
        processes.Dispose();
    }

    private int _disposed;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var (status, message) = Describe();
        return Task.FromResult(new ModuleHealth(Id, Version, status, clock.UtcNow, message));
    }

    public async Task<RealtimeStatusDto> GetStatusAsync(CancellationToken cancellationToken)
    {
        var recent = await store.GetRecentAsync(8, cancellationToken).ConfigureAwait(false);
        var total = await store.CountDetectedAsync(cancellationToken).ConfigureAwait(false);
        var settings = _settings.Settings;
        var roots = _roots;
        IReadOnlyList<RealtimeWatchedPathDto> watched = _state == RealtimeState.Disabled || roots.Count == 0
            ? ConfiguredRoots(settings).Select(r => new RealtimeWatchedPathDto(r.Path, r.IsDefault, false, null)).ToList()
            : roots.Select(r => new RealtimeWatchedPathDto(r.Path, r.IsDefault, r.IsActive, r.Error)).ToList();
        var lastTicks = Interlocked.Read(ref _lastAnalysisTicks);

        return new RealtimeStatusDto(
            _state,
            Describe().Message,
            settings with { ExtraPaths = settings.ExtraPaths ?? [] },
            watched,
            _executionActive,
            _executionMessage,
            _activeSince,
            Interlocked.Read(ref _analyzed),
            Volatile.Read(ref _threats),
            Volatile.Read(ref _suspicious),
            Volatile.Read(ref _notAnalyzed),
            Interlocked.Read(ref _dropped),
            QueueLength,
            lastTicks == 0 ? null : new DateTime(lastTicks, DateTimeKind.Utc),
            total,
            recent.Select(r =>
            {
                var known = _triggers.TryGetValue(r.ThreatId, out var t);
                return new RealtimeDetectionDto(r.ThreatId, r.DetectedAt, r.FilePath, r.ThreatName, r.Status, r.Severity, r.ActionTaken, known ? t.Trigger : null, known ? t.Process : null);
            }).ToList());
    }

    public async Task<RealtimeStatusDto> ConfigureAsync(RealtimeSettingsDto settings, string changedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var errors = settings.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        var normalized = settings with
        {
            ExtraPaths = (settings.ExtraPaths ?? []).Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p))).Distinct(PathComparer).ToList(),
        };

        RealtimeState previous;
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            previous = _state;
            await settingsStore.SaveAsync(normalized, changedBy, cancellationToken).ConfigureAwait(false);
            await StopCoreAsync().ConfigureAwait(false);
            _settings = await settingsStore.GetAsync(cancellationToken).ConfigureAwait(false);
            if (_settings.Settings.Enabled)
            {
                StartCore();
            }
        }
        finally
        {
            _lifecycle.Release();
        }

        LogConfigured(logger, changedBy, _state);
        await events.OnStateChangedAsync(previous, _state, Describe().Message, CancellationToken.None).ConfigureAwait(false);
        return await GetStatusAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Attend que la file d'attente soit vide (tests).</summary>
    public async Task WaitForIdleAsync(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        var idleSince = DateTime.MaxValue;
        while (DateTime.UtcNow < deadline)
        {
            if (QueueLength == 0 && Volatile.Read(ref _inFlight) == 0)
            {
                if (idleSince == DateTime.MaxValue)
                {
                    idleSince = DateTime.UtcNow;
                }
                else if (DateTime.UtcNow - idleSince > TimeSpan.FromMilliseconds(300))
                {
                    return;
                }
            }
            else
            {
                idleSince = DateTime.MaxValue;
            }

            await Task.Delay(50).ConfigureAwait(false);
        }

        throw new TimeoutException("La file de la protection en temps réel ne s'est pas vidée à temps.");
    }

    private int _inFlight;

    // ------------------------------------------------------------------ cycle de vie

    private void StartCore()
    {
        _state = RealtimeState.Starting;
        _cts = new CancellationTokenSource();
        _queue = Channel.CreateBounded<PendingFile>(new BoundedChannelOptions(1024) { FullMode = BoundedChannelFullMode.Wait, SingleWriter = true });

        var roots = new List<WatchedRoot>();
        foreach (var (path, isDefault) in ConfiguredRoots(_settings.Settings))
        {
            roots.Add(WatchedRoot.Create(path, isDefault, OnFileEvent, OnWatcherError));
        }

        _roots = roots;
        _executionActive = processes.TryStart(OnProcessStarted, out var executionMessage);
        _executionMessage = executionMessage;
        if (!_executionActive && processes.IsSupported)
        {
            LogExecutionUnavailable(logger, executionMessage);
        }

        var token = _cts.Token;
        var tasks = new List<Task> { Task.Run(() => SchedulerLoopAsync(token), CancellationToken.None) };
        for (var i = 0; i < WorkerCount; i++)
        {
            tasks.Add(StartWorker(_queue.Reader, token));
        }

        _tasks = tasks;
        _activeSince = clock.UtcNow;
        var active = roots.Count(r => r.IsActive);
        _state = active == 0 && !_executionActive ? RealtimeState.Faulted
            : active == 0 || active < roots.Count || (!_executionActive && processes.IsSupported) ? RealtimeState.Degraded
            : RealtimeState.Active;
    }

    private async Task StopCoreAsync()
    {
        foreach (var root in _roots)
        {
            root.Dispose();
        }

        processes.Stop();
        _executionActive = false;
        _executionMessage = "Protection désactivée.";
        if (_cts is { } cts)
        {
            await cts.CancelAsync().ConfigureAwait(false);
            _queue?.Writer.TryComplete();
            try
            {
                await Task.WhenAll(_tasks).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or TimeoutException)
            {
                LogStopTimeout(logger, ex);
            }

            cts.Dispose();
        }

        _cts = null;
        _queue = null;
        _tasks = [];
        _pending.Clear();
        Interlocked.Exchange(ref _inFlight, 0);
        _activeSince = null;
        _state = RealtimeState.Disabled;
    }

    private IEnumerable<(string Path, bool IsDefault)> ConfiguredRoots(RealtimeSettingsDto settings)
    {
        var seen = new HashSet<string>(PathComparer);
        foreach (var root in environment.DefaultRoots)
        {
            if (seen.Add(root))
            {
                yield return (root, true);
            }
        }

        foreach (var root in settings.ExtraPaths ?? [])
        {
            if (seen.Add(root))
            {
                yield return (root, false);
            }
        }
    }

    private (ModuleStatus Status, string Message) Describe()
    {
        var state = _state;
        var roots = _roots;
        var active = roots.Count(r => r.IsActive);
        var execution = _executionActive ? "exécutions surveillées" : "exécutions non surveillées";
        var recentOverflow = clock.UtcNow - new DateTime(Interlocked.Read(ref _lastOverflowTicks), DateTimeKind.Utc) < OverflowWindow;
        return state switch
        {
            RealtimeState.Disabled => (ModuleStatus.Disabled, "Désactivée par un administrateur."),
            RealtimeState.Starting => (ModuleStatus.Starting, "Démarrage de la surveillance."),
            RealtimeState.Faulted => (ModuleStatus.Faulted, "Aucun dossier ni aucune exécution n'a pu être surveillé."),
            _ when recentOverflow => (ModuleStatus.Degraded, $"Surveillance active ({active}/{roots.Count} dossier(s), {execution}) ; afflux d'événements : certains fichiers n'ont pas été analysés."),
            RealtimeState.Degraded => (ModuleStatus.Degraded, $"Surveillance partielle : {active}/{roots.Count} dossier(s), {execution}."),
            _ => (ModuleStatus.Healthy, $"Surveillance active : {active} dossier(s), {execution}."),
        };
    }

    // ------------------------------------------------------------------ événements

    private void OnFileEvent(string path, RealtimeTrigger trigger)
    {
        if (!RealtimeFileFilter.ShouldAnalyze(path, isExecution: false, _settings, environment.ProtectedPaths))
        {
            return;
        }

        Enqueue(new PendingFile(path, trigger, clock.UtcNow + environment.SettleDelay, 0, null));
    }

    private void OnProcessStarted(ProcessStartEvent process)
    {
        if (process.ImagePath is not { Length: > 0 } image || !RealtimeFileFilter.ShouldAnalyze(image, isExecution: true, _settings, environment.ProtectedPaths))
        {
            return;
        }

        Enqueue(new PendingFile(image, RealtimeTrigger.Executed, clock.UtcNow, 0, process));
    }

    private void OnWatcherError(WatchedRoot root, Exception exception)
    {
        Interlocked.Increment(ref _dropped);
        var now = clock.UtcNow;
        Interlocked.Exchange(ref _lastOverflowTicks, now.Ticks);
        if (exception is not InternalBufferOverflowException)
        {
            root.MarkFailed(exception.Message);
            _state = RealtimeState.Degraded;
        }

        var last = new DateTime(Interlocked.Read(ref _lastOverflowWarningTicks), DateTimeKind.Utc);
        if (now - last > TimeSpan.FromMinutes(10))
        {
            Interlocked.Exchange(ref _lastOverflowWarningTicks, now.Ticks);
            LogWatcherError(logger, root.Path, exception);
            _ = events.OnWarningAsync(
                "RealtimeEventsLost",
                exception is InternalBufferOverflowException
                    ? $"Afflux d'événements dans {root.Path} : certains fichiers n'ont pas pu être analysés en temps réel. Une analyse rapide est recommandée."
                    : $"Surveillance interrompue pour {root.Path} : {exception.Message}",
                CancellationToken.None);
        }
    }

    private void Enqueue(PendingFile item)
    {
        if (_state is RealtimeState.Disabled)
        {
            return;
        }

        if (_pending.Count >= MaxPending && !_pending.ContainsKey(item.Path))
        {
            Interlocked.Increment(ref _dropped);
            Interlocked.Exchange(ref _lastOverflowTicks, clock.UtcNow.Ticks);
            return;
        }

        _pending.AddOrUpdate(
            item.Path,
            item,
            (_, existing) => item.Trigger == RealtimeTrigger.Executed
                ? item
                : existing with { DueAt = item.DueAt, Trigger = existing.Trigger == RealtimeTrigger.Created ? RealtimeTrigger.Created : item.Trigger });
    }

    // ------------------------------------------------------------------ traitement

    private async Task SchedulerLoopAsync(CancellationToken token)
    {
        var writer = _queue!.Writer;
        var lastRefresh = clock.UtcNow;
        try
        {
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(SchedulerTick, token).ConfigureAwait(false);
                var now = clock.UtcNow;
                foreach (var pair in _pending)
                {
                    if (pair.Value.DueAt <= now && _pending.TryRemove(pair))
                    {
                        Interlocked.Increment(ref _inFlight);
                        await writer.WriteAsync(pair.Value, token).ConfigureAwait(false);
                    }
                }

                if (now - lastRefresh > SettingsRefresh)
                {
                    lastRefresh = now;
                    await RefreshExclusionsAsync(token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
    }

    private async Task RefreshExclusionsAsync(CancellationToken token)
    {
        try
        {
            var fresh = await settingsStore.GetAsync(token).ConfigureAwait(false);

            // Seules les exclusions sont rechargées à chaud ; les dossiers et options changent via ConfigureAsync.
            _settings = _settings with { ExcludedPaths = fresh.ExcludedPaths, ExcludedExtensions = fresh.ExcludedExtensions, ExcludedHashes = fresh.ExcludedHashes };
        }
#pragma warning disable CA1031 // Une erreur de lecture ponctuelle conserve les exclusions précédentes.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogRefreshFailed(logger, ex);
        }
    }

    /// <summary>Fils de travail de priorité basse, pour ne pas pénaliser l'utilisateur.</summary>
    private Task StartWorker(ChannelReader<PendingFile> reader, CancellationToken token)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                WorkerLoopAsync(reader, token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
            }
            catch (ChannelClosedException)
            {
            }

            done.TrySetResult();
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = "UPLINE realtime worker",
        };
        thread.Start();
        return done.Task;
    }

    private async Task WorkerLoopAsync(ChannelReader<PendingFile> reader, CancellationToken token)
    {
        while (await reader.WaitToReadAsync(token).ConfigureAwait(false))
        {
            while (reader.TryRead(out var item))
            {
                try
                {
                    await ProcessAsync(item, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    throw;
                }
#pragma warning disable CA1031 // Une erreur sur un fichier ne doit jamais arrêter la protection.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    Interlocked.Increment(ref _notAnalyzed);
                    LogProcessingFailed(logger, item.Path, ex);
                }
                finally
                {
                    Interlocked.Decrement(ref _inFlight);
                }
            }
        }
    }

    internal async Task ProcessAsync(PendingFile item, CancellationToken token)
    {
        var settings = _settings;
        FileInfo info;
        try
        {
            info = new FileInfo(item.Path);
            if (!info.Exists)
            {
                return; // Fichier temporaire déjà supprimé : rien à analyser.
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Interlocked.Increment(ref _notAnalyzed);
            return;
        }

        if (info.Length > settings.MaxFileSizeBytes)
        {
            Interlocked.Increment(ref _notAnalyzed);
            return;
        }

        var stamp = ContentStamp();
        var key = new CacheEntry(info.Length, info.LastWriteTimeUtc, stamp);
        if (_cache.TryGetValue(item.Path, out var cached) && cached == key)
        {
            return;
        }

        var verdict = await analyzer.AnalyzeFileAsync(_sessionId, item.Path, token).ConfigureAwait(false);
        if (verdict.Status is DetectionStatus.Error)
        {
            // Fichier encore verrouillé par le programme qui l'écrit : nouvel essai, puis abandon signalé.
            if (item.Attempt + 1 < MaxAttempts && File.Exists(item.Path))
            {
                var delay = TimeSpan.FromMilliseconds(Math.Min(15_000, 500 * Math.Pow(2, item.Attempt)));
                Enqueue(item with { Attempt = item.Attempt + 1, DueAt = clock.UtcNow + delay });
            }
            else
            {
                Interlocked.Increment(ref _notAnalyzed);
            }

            return;
        }

        Interlocked.Increment(ref _analyzed);
        Interlocked.Exchange(ref _lastAnalysisTicks, clock.UtcNow.Ticks);
        if (verdict.Status is DetectionStatus.Inconclusive)
        {
            Interlocked.Increment(ref _notAnalyzed);
            return;
        }

        if (verdict.Status == DetectionStatus.Clean || verdict.Sha256 is { } hash && settings.ExcludedHashes.Contains(hash))
        {
            Remember(item.Path, key);
            return;
        }

        if (verdict.Status == DetectionStatus.Detected && await IsAllowedByAdministratorAsync(verdict.Sha256, token).ConfigureAwait(false))
        {
            LogAllowed(logger, item.Path, verdict.ThreatName);
            Remember(item.Path, key);
            return;
        }

        await HandleThreatAsync(item, verdict, settings).ConfigureAwait(false);
    }

    private async Task HandleThreatAsync(PendingFile item, FileVerdict verdict, RealtimeSettingsSnapshot settings)
    {
        var threatId = await store.RecordThreatAsync(verdict, CancellationToken.None).ConfigureAwait(false);
        if (_triggers.Count > 500)
        {
            _triggers.Clear();
        }

        _triggers[threatId] = (item.Trigger, item.Process?.ProcessName);

        var response = RealtimeResponse.None;
        Guid? quarantineId = null;
        var terminated = false;
        if (verdict.Status == DetectionStatus.Detected)
        {
            Interlocked.Increment(ref _threats);
            if (item.Process is { } process && settings.Settings.TerminateProcesses)
            {
                terminated = processes.TryTerminate(process.ProcessId, item.Path, out var error);
                if (!terminated)
                {
                    LogTerminateFailed(logger, process.ProcessId, item.Path, error);
                }
            }

            if (settings.Settings.AutoQuarantine && _quarantine is not null && verdict.Sha256 is not null)
            {
                try
                {
                    var isolated = await _quarantine.IsolateAsync(new QuarantineIsolationRequest(verdict.FilePath, verdict.Sha256, verdict.ThreatName ?? "Inconnu", threatId), CancellationToken.None).ConfigureAwait(false);
                    response = isolated.Status == QuarantineStatus.Isolated ? RealtimeResponse.Quarantined : RealtimeResponse.QuarantineFailed;
                    quarantineId = isolated.Id;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UplineException or InvalidOperationException)
                {
                    response = RealtimeResponse.QuarantineFailed;
                    LogQuarantineFailed(logger, verdict.FilePath, ex);
                }
            }

            await store.SetResponseAsync(threatId, response, CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            Interlocked.Increment(ref _suspicious);
        }

        LogThreat(logger, verdict.Status, verdict.ThreatName, verdict.FilePath, item.Trigger, response);
        await events.OnThreatAsync(new RealtimeThreatEvent(threatId, verdict, item.Trigger, response, quarantineId, item.Process?.ProcessName, terminated), CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>
    /// Un fichier restauré par un administrateur malgré sa détection n'est pas isolé de nouveau :
    /// la décision humaine prime sur la détection automatique.
    /// </summary>
    private async Task<bool> IsAllowedByAdministratorAsync(string? sha256, CancellationToken token)
    {
        if (sha256 is null || _quarantine is null)
        {
            return false;
        }

        var items = await _quarantine.GetItemsAsync(token).ConfigureAwait(false);
        return items.Any(i => i.Status == QuarantineStatus.Restored && string.Equals(i.Sha256, sha256, StringComparison.OrdinalIgnoreCase));
    }

    private void Remember(string path, CacheEntry entry)
    {
        if (_cache.Count >= MaxCacheEntries)
        {
            _cache.Clear();
        }

        _cache[path] = entry;
    }

    private string? ContentStamp()
    {
        var info = _content?.GetContentInfo();
        return info is null ? null : $"{info.SignaturesVersion}|{info.SignaturesSha256}|{info.YaraRulesVersion}|{info.YaraRulesSha256}";
    }

    internal sealed record PendingFile(string Path, RealtimeTrigger Trigger, DateTime DueAt, int Attempt, ProcessStartEvent? Process);

    private sealed record CacheEntry(long Length, DateTime LastWriteUtc, string? ContentStamp);

    // ------------------------------------------------------------------ journalisation

    [LoggerMessage(Level = LogLevel.Information, Message = "Protection en temps réel : {State}")]
    private static partial void LogStateChanged(ILogger logger, RealtimeState state);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : {Message}")]
    private static partial void LogExecutionUnavailable(ILogger logger, string message);

    [LoggerMessage(Level = LogLevel.Information, Message = "Protection en temps réel reconfigurée par {Actor} : {State}")]
    private static partial void LogConfigured(ILogger logger, string actor, RealtimeState state);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : {Status} {Threat} dans {Path} ({Trigger}) → {Response}")]
    private static partial void LogThreat(ILogger logger, DetectionStatus status, string? threat, string path, RealtimeTrigger trigger, RealtimeResponse response);

    [LoggerMessage(Level = LogLevel.Information, Message = "Temps réel : {Path} ({Threat}) laissé en place, restauré auparavant par un administrateur")]
    private static partial void LogAllowed(ILogger logger, string path, string? threat);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : arrêt du processus {ProcessId} ({Path}) impossible : {Error}")]
    private static partial void LogTerminateFailed(ILogger logger, int processId, string path, string? error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : mise en quarantaine impossible : {Path}")]
    private static partial void LogQuarantineFailed(ILogger logger, string path, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : erreur de surveillance de {Root}")]
    private static partial void LogWatcherError(ILogger logger, string root, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : analyse de {Path} en échec")]
    private static partial void LogProcessingFailed(ILogger logger, string path, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : rechargement des exclusions impossible")]
    private static partial void LogRefreshFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Temps réel : arrêt des fils de travail hors délai")]
    private static partial void LogStopTimeout(ILogger logger, Exception exception);
}
