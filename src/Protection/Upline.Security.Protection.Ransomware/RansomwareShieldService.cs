using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;

namespace Upline.Security.Protection.Ransomware;

/// <summary>
/// Bouclier anti-ransomware.
/// <list type="number">
/// <item>Dossiers protégés : les opérations fichiers (écriture, renommage, suppression, création) y sont
/// attribuées au processus émetteur grâce à la session ETW noyau, et des fichiers leurres y sont déposés.</item>
/// <item>Détection des chiffrements massifs : inspection du contenu réécrit (format détruit, entropie),
/// extensions remplacées, notes de rançon, suppressions, corrélés par processus sur 60 secondes.</item>
/// <item>Blocage : le processus responsable est gelé puis arrêté avec ses descendants, et son exécutable
/// est mis en quarantaine (sauf interpréteurs et binaires Windows, arrêtés uniquement).</item>
/// </list>
/// Le module ne se déclare sain que si la surveillance noyau fonctionne réellement.
/// </summary>
public sealed partial class RansomwareShieldService : ISecurityModule, IRansomwareShield, IAsyncDisposable
{
    public const string Id = "protection.ransomware";
    public const string ThreatNameBehavior = "Behavior:Win32/Ransomware.MassEncryption";
    public const string ThreatNameDecoy = "Behavior:Win32/Ransomware.DecoyTampering";

    private static readonly TimeSpan WriteSettleDelay = TimeSpan.FromMilliseconds(600);

    private static readonly HashSet<string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost",
        "explorer", "dwm", "fontdrvhost", "MsMpEng", "NisSrv", "MpDefenderCoreService", "SearchIndexer", "TrustedInstaller", "TiWorker",
    };

    private static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "python", "pythonw",
        "node", "java", "javaw", "dotnet", "msiexec", "wmic",
    };

    private readonly IFileActivitySource _source;
    private readonly IProcessController _processes;
    private readonly IRansomwareSettingsStore _settingsStore;
    private readonly IRansomwareIncidentSink _incidents;
    private readonly IQuarantineService? _quarantine;
    private readonly RansomwareEnvironment _environment;
    private readonly IClock _clock;
    private readonly ILogger<RansomwareShieldService> _logger;
    private readonly DecoyFiles _decoys = new();
    private readonly SemaphoreSlim _configure = new(1, 1);
    private readonly ConcurrentDictionary<int, (ProcessIdentity? Identity, DateTime At)> _identities = new();
    private readonly Dictionary<string, (FileActivityEvent Event, DateTime LastAt)> _pendingWrites = new(StringComparer.OrdinalIgnoreCase);
    private readonly int _ownProcessId = Environment.ProcessId;

    private Channel<FileActivityEvent> _channel = CreateChannel();
    private CancellationTokenSource? _loopCts;
    private Task? _loop;
    private RansomwareBehaviorAnalyzer _analyzer;
    private RansomwareSettingsDto _settings;
    private volatile string[] _roots = [];
    private volatile string[] _excluded;
    private HashSet<string> _trusted = new(StringComparer.OrdinalIgnoreCase);
    private ModuleStatus _status = ModuleStatus.Starting;
    private string _statusMessage = "Initialisation.";
    private DateTime? _monitoringSince;
    private long _eventsAnalyzed;
    private long _filesInspected;
    private long _droppedEvents;
    private int _blocked;
    private int _alerts;

    public RansomwareShieldService(
        IFileActivitySource source,
        IProcessController processes,
        IRansomwareSettingsStore settingsStore,
        IRansomwareIncidentSink incidents,
        IEnumerable<IQuarantineService> quarantine,
        RansomwareEnvironment environment,
        IClock clock,
        ILogger<RansomwareShieldService> logger)
    {
        ArgumentNullException.ThrowIfNull(quarantine);
        ArgumentNullException.ThrowIfNull(environment);
        _source = source;
        _processes = processes;
        _settingsStore = settingsStore;
        _incidents = incidents;
        _quarantine = quarantine.FirstOrDefault();
        _environment = environment;
        _clock = clock;
        _logger = logger;
        _excluded = environment.ExcludedRoots.Select(Normalize).ToArray();
        _settings = Defaults(environment.SuggestedFoldersProvider());
        _analyzer = new RansomwareBehaviorAnalyzer(RansomwareThresholds.For(_settings.Sensitivity), _decoys.IsDecoy);
    }

    public string ModuleId => Id;

    public string Version => "1.0.0";

    public ModuleCategory Category => ModuleCategory.Protection;

    public RansomwareSettingsDto Settings => _settings;

    /// <summary>Paramètres par défaut : protection active, blocage, sensibilité équilibrée, dossiers personnels.</summary>
    public static RansomwareSettingsDto Defaults(IReadOnlyList<string> suggestedFolders) =>
        new(suggestedFolders.Count > 0, RansomwareAction.Block, RansomwareSensitivity.Balanced, suggestedFolders, [], DecoyFiles: true);

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        var stored = await _settingsStore.GetAsync(cancellationToken).ConfigureAwait(false);
        await ApplyAsync(stored?.Normalize() ?? _settings, cancellationToken).ConfigureAwait(false);
    }

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var lost = _source.LostEvents + Interlocked.Read(ref _droppedEvents);
        var status = _status;
        var message = _statusMessage;
        if (status == ModuleStatus.Healthy && !_source.IsRunning)
        {
            status = ModuleStatus.Faulted;
            message = "La session de surveillance noyau s'est arrêtée.";
        }
        else if (status == ModuleStatus.Healthy && lost > 0)
        {
            message += $" {lost} événement(s) perdu(s) sous forte charge.";
        }

        return Task.FromResult(new ModuleHealth(Id, Version, status, _clock.UtcNow, message));
    }

    public async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        await StopMonitoringAsync().ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        await StopMonitoringAsync().ConfigureAwait(false);
        _source.Dispose();
        _configure.Dispose();
    }

    public async Task<RansomwareOverviewDto> GetOverviewAsync(CancellationToken cancellationToken)
    {
        var incidents = await _incidents.ListAsync(50, cancellationToken).ConfigureAwait(false);
        var health = await GetHealthAsync(cancellationToken).ConfigureAwait(false);
        var stats = new RansomwareStatisticsDto(
            Interlocked.Read(ref _eventsAnalyzed),
            Interlocked.Read(ref _filesInspected),
            Volatile.Read(ref _blocked),
            Volatile.Read(ref _alerts),
            _decoys.Count,
            _monitoringSince);
        return new RansomwareOverviewDto(health.Status, health.Status == ModuleStatus.Healthy, health.Message, _settings, stats, incidents, _environment.SuggestedFoldersProvider());
    }

    public async Task<RansomwareSettingsDto> ConfigureAsync(RansomwareSettingsDto requested, string requestedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(requested);
        Guard.NotNullOrWhiteSpace(requestedBy);
        var errors = requested.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        var settings = requested.Normalize();
        foreach (var folder in settings.ProtectedFolders)
        {
            if (_excluded.Any(e => IsUnder(Normalize(folder), e) || IsUnder(e, Normalize(folder))))
            {
                throw new UplineValidationException($"Le dossier {folder} contient ou fait partie des données d'UPLINE SECURITY.");
            }
        }

        await _settingsStore.SaveAsync(settings, requestedBy, cancellationToken).ConfigureAwait(false);
        await ApplyAsync(settings, cancellationToken).ConfigureAwait(false);
        return _settings;
    }

    private async Task ApplyAsync(RansomwareSettingsDto settings, CancellationToken cancellationToken)
    {
        await _configure.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var previousRoots = _roots;
            _settings = settings;
            _trusted = new HashSet<string>(settings.TrustedApplications, StringComparer.OrdinalIgnoreCase);
            _roots = settings.ProtectedFolders.Select(Normalize).ToArray();
            _analyzer.Thresholds = RansomwareThresholds.For(settings.Sensitivity);

            if (!_source.IsSupported)
            {
                SetStatus(ModuleStatus.Unavailable, "La protection anti-ransomware repose sur le traçage noyau ETW de Windows : indisponible sur cette plateforme.");
                return;
            }

            // Leurres : retirés des dossiers qui ne sont plus protégés, (re)déployés dans les autres.
            var roots = _roots;
            _decoys.Remove(p => !settings.Enabled || !settings.DecoyFiles || !roots.Any(r => IsUnder(Normalize(p), r)));
            if (!settings.Enabled)
            {
                await StopMonitoringAsync().ConfigureAwait(false);
                SetStatus(ModuleStatus.Degraded, "Protection anti-ransomware désactivée par un administrateur.");
                return;
            }

            if (settings.DecoyFiles)
            {
                foreach (var error in _decoys.Deploy(settings.ProtectedFolders))
                {
                    LogDecoyFailed(_logger, error);
                }
            }

            if (!_source.IsRunning)
            {
                try
                {
                    StartLoop();
                    _source.Start(IsInScope, OnActivity);
                    _monitoringSince = _clock.UtcNow;
                }
                catch (PlatformNotSupportedException ex)
                {
                    await StopMonitoringAsync().ConfigureAwait(false);
                    SetStatus(ModuleStatus.Unavailable, ex.Message);
                    return;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException or IOException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException)
                {
                    await StopMonitoringAsync().ConfigureAwait(false);
                    LogStartFailed(_logger, ex);
                    SetStatus(ModuleStatus.Faulted, "Impossible de démarrer la surveillance noyau (ETW) : " + ex.Message);
                    return;
                }
            }

            var missing = settings.ProtectedFolders.Count(f => !Directory.Exists(f));
            var text = $"Surveillance active : {settings.ProtectedFolders.Count} dossier(s) protégé(s), {_decoys.Count} leurre(s), " +
                (settings.Action == RansomwareAction.Block ? "blocage automatique." : "alerte seule (aucun blocage).");
            if (missing > 0)
            {
                text += $" {missing} dossier(s) introuvable(s).";
            }

            SetStatus(ModuleStatus.Healthy, text);
            if (!previousRoots.SequenceEqual(_roots))
            {
                LogScopeChanged(_logger, _roots.Length);
            }
        }
        finally
        {
            _configure.Release();
        }
    }

    private void SetStatus(ModuleStatus status, string message)
    {
        _status = status;
        _statusMessage = message;
    }

    // ------------------------------------------------------------------ flux d'événements

    private bool IsInScope(string path)
    {
        var roots = _roots;
        if (roots.Length == 0)
        {
            return false;
        }

        var normalized = path;
        var inRoot = false;
        foreach (var root in roots)
        {
            if (IsUnder(normalized, root))
            {
                inRoot = true;
                break;
            }
        }

        if (!inRoot)
        {
            return false;
        }

        foreach (var excluded in _excluded)
        {
            if (IsUnder(normalized, excluded))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Appelé par la source (thread ETW) : ne fait qu'empiler, jamais de travail bloquant.</summary>
    private void OnActivity(FileActivityEvent activity)
    {
        if (activity.ProcessId is 0 or 4 || activity.ProcessId == _ownProcessId)
        {
            return;
        }

        if (!_channel.Writer.TryWrite(activity))
        {
            Interlocked.Increment(ref _droppedEvents);
        }
    }

    /// <summary>Injecte un événement (tests et diagnostic) dans la boucle de traitement.</summary>
    public void Submit(FileActivityEvent activity) => OnActivity(activity);

    private void StartLoop()
    {
        if (_loop is not null)
        {
            return;
        }

        _channel = CreateChannel();
        _loopCts = new CancellationTokenSource();
        var token = _loopCts.Token;
        _loop = Task.Run(() => ProcessLoopAsync(token), CancellationToken.None);
    }

    private async Task StopMonitoringAsync()
    {
        if (_source.IsRunning)
        {
            _source.Stop();
        }

        _monitoringSince = null;
        if (_loopCts is not null)
        {
            await _loopCts.CancelAsync().ConfigureAwait(false);
            _channel.Writer.TryComplete();
            try
            {
                if (_loop is not null)
                {
                    await _loop.ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }

            _loopCts.Dispose();
            _loopCts = null;
            _loop = null;
        }
    }

    private async Task ProcessLoopAsync(CancellationToken cancellationToken)
    {
        var reader = _channel.Reader;
        var lastSweep = _clock.UtcNow;
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var tick = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                tick.CancelAfter(TimeSpan.FromMilliseconds(250));
                try
                {
                    if (await reader.WaitToReadAsync(tick.Token).ConfigureAwait(false))
                    {
                        while (reader.TryRead(out var activity))
                        {
                            await HandleAsync(activity, cancellationToken).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        return;
                    }
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    // Intervalle écoulé sans événement.
                }

                await FlushPendingWritesAsync(force: false, cancellationToken).ConfigureAwait(false);
                var now = _clock.UtcNow;
                if (now - lastSweep > TimeSpan.FromSeconds(30))
                {
                    lastSweep = now;
                    _analyzer.Sweep(now);
                    foreach (var (pid, entry) in _identities)
                    {
                        if (now - entry.At > TimeSpan.FromMinutes(5))
                        {
                            _identities.TryRemove(pid, out _);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // La boucle de protection ne doit jamais s'arrêter sur une erreur ponctuelle.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogLoopError(_logger, ex);
            }
        }
    }

    private async Task HandleAsync(FileActivityEvent activity, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _eventsAnalyzed);
        if (IsTrusted(activity.ProcessId))
        {
            return;
        }

        switch (activity.Kind)
        {
            case FileActivityKind.Written:
                // Les écritures d'un même fichier sont regroupées : inspection après stabilisation.
                _pendingWrites[activity.Path] = (activity, _clock.UtcNow);
                if (_pendingWrites.Count > 512)
                {
                    await FlushPendingWritesAsync(force: true, cancellationToken).ConfigureAwait(false);
                }

                // Les notes de rançon et les leurres n'attendent pas.
                if (_decoys.IsDecoy(activity.Path) || RansomwareBehaviorAnalyzer.IsRansomNote(activity.Path))
                {
                    await ObserveAsync(activity, null, cancellationToken).ConfigureAwait(false);
                }

                break;
            case FileActivityKind.Renamed when activity.NewPath is not null:
                _pendingWrites.Remove(activity.Path);
                ContentVerdict? verdict = null;
                if (!_decoys.IsDecoy(activity.Path) && RansomwareBehaviorAnalyzer.IsSuspiciousRename(activity.Path, activity.NewPath))
                {
                    verdict = ContentInspector.Inspect(activity.NewPath);
                    Interlocked.Increment(ref _filesInspected);
                }

                await ObserveAsync(activity, verdict, cancellationToken).ConfigureAwait(false);
                break;
            case FileActivityKind.Deleted:
                _pendingWrites.Remove(activity.Path);
                await ObserveAsync(activity, null, cancellationToken).ConfigureAwait(false);
                break;
            default:
                await ObserveAsync(activity, null, cancellationToken).ConfigureAwait(false);
                break;
        }
    }

    private async Task FlushPendingWritesAsync(bool force, CancellationToken cancellationToken)
    {
        if (_pendingWrites.Count == 0)
        {
            return;
        }

        var now = _clock.UtcNow;
        var ready = _pendingWrites.Where(p => force || now - p.Value.LastAt >= WriteSettleDelay).ToList();
        foreach (var (path, (activity, _)) in ready)
        {
            _pendingWrites.Remove(path);
            if (_decoys.IsDecoy(path))
            {
                continue;
            }

            var verdict = ContentInspector.Inspect(path);
            Interlocked.Increment(ref _filesInspected);
            await ObserveAsync(activity, verdict, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ObserveAsync(FileActivityEvent activity, ContentVerdict? verdict, CancellationToken cancellationToken)
    {
        var detection = _analyzer.Observe(activity, verdict);
        if (detection is not null)
        {
            // Les écritures en attente du même processus ne doivent plus être analysées.
            foreach (var key in _pendingWrites.Where(p => p.Value.Event.ProcessId == detection.ProcessId).Select(p => p.Key).ToList())
            {
                _pendingWrites.Remove(key);
            }

            await RespondAsync(detection, cancellationToken).ConfigureAwait(false);
        }
    }

    private bool IsTrusted(int processId)
    {
        var trusted = _trusted;
        if (trusted.Count == 0)
        {
            return false;
        }

        var identity = Identify(processId);
        return identity?.ImagePath is { } path && trusted.Contains(path);
    }

    private ProcessIdentity? Identify(int processId)
    {
        var now = _clock.UtcNow;
        if (_identities.TryGetValue(processId, out var cached) && now - cached.At < TimeSpan.FromMinutes(2))
        {
            return cached.Identity;
        }

        var identity = _processes.Describe(processId);
        _identities[processId] = (identity, now);
        return identity;
    }

    // ------------------------------------------------------------------ réponse

    private async Task RespondAsync(RansomwareDetection detection, CancellationToken cancellationToken)
    {
        var settings = _settings;
        var identity = Identify(detection.ProcessId) ?? new ProcessIdentity(detection.ProcessId, $"PID {detection.ProcessId}", null);
        var critical = CriticalProcesses.Contains(identity.Name) || IsProductBinary(identity.ImagePath);
        var stopped = false;
        var quarantined = false;
        Guid? quarantineId = null;
        string? sha256 = null;
        var notes = new List<string> { detection.Reason };

        if (settings.Action == RansomwareAction.Block && !critical)
        {
            // Gel immédiat (plus aucune écriture), puis arrêt de l'arbre de processus.
            var suspended = _processes.Suspend(detection.ProcessId);
            stopped = _processes.Terminate(detection.ProcessId);
            notes.Add(stopped ? "Processus arrêté." : suspended ? "Processus gelé, arrêt impossible." : "Arrêt du processus impossible.");
            if (stopped)
            {
                Interlocked.Increment(ref _blocked);
            }

            if (identity.ImagePath is { } image && File.Exists(image))
            {
                sha256 = await HashAsync(image, cancellationToken).ConfigureAwait(false);
                if (IsInterpreterOrSystem(identity))
                {
                    notes.Add("Interpréteur ou composant Windows : arrêté mais non mis en quarantaine.");
                }
                else if (_quarantine is not null && sha256 is not null)
                {
                    try
                    {
                        var item = await _quarantine.IsolateAsync(new QuarantineIsolationRequest(image, sha256, ThreatName(detection), null), cancellationToken).ConfigureAwait(false);
                        quarantined = true;
                        quarantineId = item.Id;
                        notes.Add("Exécutable mis en quarantaine.");
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or UplineException)
                    {
                        notes.Add("Mise en quarantaine de l'exécutable impossible : " + ex.Message);
                    }
                }
            }
        }
        else
        {
            Interlocked.Increment(ref _alerts);
            notes.Add(critical
                ? "Processus système critique : alerte seule, aucun arrêt."
                : "Mode alerte seule : aucun processus arrêté.");
        }

        // L'état « signalé » est conservé (10 min) : les événements encore en file pour ce processus
        // arrêté ne doivent pas produire un second incident.

        var incident = new RansomwareIncidentDto(
            Guid.CreateVersion7(),
            _clock.UtcNow,
            detection.ProcessId,
            identity.Name,
            identity.ImagePath,
            detection.Score,
            detection.FilesAffected,
            detection.Indicators,
            detection.SampleFiles,
            critical ? RansomwareAction.AlertOnly : settings.Action,
            stopped,
            quarantined,
            string.Join(" ", notes));
        LogIncident(_logger, identity.Name, detection.ProcessId, detection.FilesAffected, stopped);
        try
        {
            await _incidents.RecordAsync(incident, sha256, quarantineId, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // La réponse a eu lieu : un échec d'enregistrement ne doit pas arrêter la protection.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogRecordFailed(_logger, ex);
        }
    }

    private static string ThreatName(RansomwareDetection detection) =>
        detection.Indicators.Contains(RansomwareIndicator.DecoyTouched) ? ThreatNameDecoy : ThreatNameBehavior;

    private static bool IsInterpreterOrSystem(ProcessIdentity identity)
    {
        if (Interpreters.Contains(identity.Name))
        {
            return true;
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return identity.ImagePath is { } path && windows.Length > 0 && IsUnder(Normalize(path), Normalize(windows));
    }

    private static bool IsProductBinary(string? imagePath) =>
        imagePath is not null && string.Equals(Path.GetDirectoryName(imagePath), AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase);

    private static async Task<string?> HashAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            return Sha256Hash.FromBytes(await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static Channel<FileActivityEvent> CreateChannel() =>
        Channel.CreateBounded<FileActivityEvent>(new BoundedChannelOptions(50_000)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropWrite,
        });

    private static string Normalize(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    private static bool IsUnder(string path, string root) =>
        path.StartsWith(root, StringComparison.OrdinalIgnoreCase)
        && (path.Length == root.Length || path[root.Length] == Path.DirectorySeparatorChar || path[root.Length] == Path.AltDirectorySeparatorChar);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Anti-ransomware : {Process} (PID {ProcessId}) a altéré {Files} fichier(s) protégé(s) ; arrêté : {Stopped}")]
    private static partial void LogIncident(ILogger logger, string process, int processId, int files, bool stopped);

    [LoggerMessage(Level = LogLevel.Error, Message = "Démarrage de la surveillance anti-ransomware impossible")]
    private static partial void LogStartFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Leurre anti-ransomware non déployé : {Error}")]
    private static partial void LogDecoyFailed(ILogger logger, string error);

    [LoggerMessage(Level = LogLevel.Information, Message = "Anti-ransomware : {Count} dossier(s) protégé(s)")]
    private static partial void LogScopeChanged(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Error, Message = "Erreur dans la boucle de traitement anti-ransomware")]
    private static partial void LogLoopError(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Enregistrement de l'incident anti-ransomware impossible")]
    private static partial void LogRecordFailed(ILogger logger, Exception exception);
}
