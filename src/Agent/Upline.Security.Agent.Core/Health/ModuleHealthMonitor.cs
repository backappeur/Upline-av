using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Data.Models;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Health;

/// <summary>
/// Orchestration du cycle de vie des modules et supervision de leur santé.
/// Un module qui échoue, dépasse son délai ou lève une exception est marqué Faulted.
/// Un module soumis à licence (<see cref="EditionCatalog.ModuleFeatures"/>) n'est démarré que si
/// l'édition l'inclut ; il est démarré ou arrêté à chaud lorsque la licence change.
/// </summary>
public sealed partial class ModuleHealthMonitor(
    IEnumerable<ISecurityModule> modules,
    IEngineStateRepository engineStates,
    IActivityJournal journal,
    INotificationPublisher notifications,
    IClock clock,
    ILogger<ModuleHealthMonitor> logger,
    IEnumerable<ILicenseService>? licenses = null) : IDisposable
{
    private static readonly TimeSpan ModuleTimeout = TimeSpan.FromSeconds(5);
    private readonly List<ISecurityModule> _modules = modules.OrderBy(m => m.Category).ThenBy(m => m.ModuleId, StringComparer.Ordinal).ToList();
    private readonly ConcurrentDictionary<string, ModuleHealth> _last = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, bool> _running = new(StringComparer.Ordinal);
    private readonly ILicenseService? _license = licenses?.FirstOrDefault();
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private bool _initialized;
    private long _licenseGeneration = -1;
    private LicenseState? _licenseState;

    public IReadOnlyList<ISecurityModule> Modules => _modules;

    public void Dispose() => _lifecycle.Dispose();

    public async Task InitializeAllAsync(CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_license is not null)
            {
                var status = _license.GetStatus();
                _licenseGeneration = _license.Generation;
                _licenseState = status.State;
            }

            foreach (var module in _modules)
            {
                if (IsBlockedByLicense(module, out var feature))
                {
                    LogModuleNotLicensed(logger, module.ModuleId, feature);
                    continue;
                }

                await StartModuleAsync(module, cancellationToken).ConfigureAwait(false);
            }

            _initialized = true;
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>
    /// Applique un changement de licence : démarre les modules désormais inclus, arrête ceux qui ne le
    /// sont plus, journalise et notifie. Appelé à chaque supervision et après chaque action de licence.
    /// </summary>
    public async Task ApplyLicenseAsync(CancellationToken cancellationToken)
    {
        if (_license is null || !_initialized)
        {
            return;
        }

        var status = _license.GetStatus();
        var generation = _license.Generation;
        if (generation == Interlocked.Read(ref _licenseGeneration) && status.State == _licenseState)
        {
            return;
        }

        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (generation != _licenseGeneration)
            {
                foreach (var module in _modules)
                {
                    var blocked = IsBlockedByLicense(module, out _);
                    var running = _running.ContainsKey(module.ModuleId);
                    if (!blocked && !running)
                    {
                        await StartModuleAsync(module, cancellationToken).ConfigureAwait(false);
                    }
                    else if (blocked && running)
                    {
                        await StopModuleAsync(module, cancellationToken).ConfigureAwait(false);
                    }
                }
            }

            var changed = status.State != _licenseState || generation != _licenseGeneration;
            Interlocked.Exchange(ref _licenseGeneration, generation);
            _licenseState = status.State;
            if (changed)
            {
                var level = status.State is LicenseState.Invalid or LicenseState.Expired ? LogLevelKind.Warning : LogLevelKind.Information;
                await journal.WriteAsync(level, LogCategory.Service, NotificationTypes.LicenseChanged,
                    $"Licence : édition {EditionCatalog.NameOf(status.EffectiveEdition)}. {status.Message}", cancellationToken).ConfigureAwait(false);
                await notifications.PublishAsync(NotificationTypes.LicenseChanged,
                    new LicenseChangedEvent(status.State, status.EffectiveEdition, status.Message), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public async Task ShutdownAllAsync(CancellationToken cancellationToken)
    {
        foreach (var module in Enumerable.Reverse(_modules).Where(m => _running.ContainsKey(m.ModuleId) || !_initialized))
        {
            try
            {
                await module.ShutdownAsync(cancellationToken).WaitAsync(ModuleTimeout, cancellationToken).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // L'arrêt doit se poursuivre pour les autres modules.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogModuleShutdownFailed(logger, ex, module.ModuleId);
            }
        }
    }

    /// <summary>Vérifie tous les modules, persiste leur état et notifie les changements.</summary>
    public async Task<IReadOnlyList<ModuleHealthDto>> CheckAllAsync(CancellationToken cancellationToken)
    {
        await ApplyLicenseAsync(cancellationToken).ConfigureAwait(false);
        var results = new List<ModuleHealthDto>(_modules.Count);
        foreach (var module in _modules)
        {
            var health = await CheckAsync(module, cancellationToken).ConfigureAwait(false);
            results.Add(new ModuleHealthDto(health.ModuleId, health.Version, module.Category, health.Status, health.CheckedAt, health.Message, module.PlannedRelease));

            var previous = _last.TryGetValue(module.ModuleId, out var p) ? p : null;
            _last[module.ModuleId] = health;
            if (previous is null || previous.Status != health.Status)
            {
                await PersistAsync(health, cancellationToken).ConfigureAwait(false);
                if (previous is not null)
                {
                    await OnStatusChangedAsync(previous, health, cancellationToken).ConfigureAwait(false);
                }
            }
        }

        return results;
    }

    private bool IsBlockedByLicense(ISecurityModule module, out LicenseFeature feature)
    {
        feature = default;
        // Un module pas encore implémenté reste « Unavailable » : la licence ne le fait jamais paraître disponible.
        return _license is not null
            && module.PlannedRelease is null
            && EditionCatalog.ModuleFeatures.TryGetValue(module.ModuleId, out feature)
            && !_license.IsEnabled(feature);
    }

    private async Task StartModuleAsync(ISecurityModule module, CancellationToken cancellationToken)
    {
        try
        {
            await module.InitializeAsync(cancellationToken).WaitAsync(ModuleTimeout, cancellationToken).ConfigureAwait(false);
            _running[module.ModuleId] = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Le module reste considéré comme démarré : son état de santé signalera l'échec.
            _running[module.ModuleId] = true;
            LogModuleInitFailed(logger, ex, module.ModuleId);
            await RecordErrorAsync(module.ModuleId, "INIT_FAILED", ex, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task StopModuleAsync(ISecurityModule module, CancellationToken cancellationToken)
    {
        _running.TryRemove(module.ModuleId, out _);
        try
        {
            await module.ShutdownAsync(cancellationToken).WaitAsync(ModuleTimeout, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // L'arrêt d'un module pour raison de licence ne doit pas interrompre la supervision.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogModuleShutdownFailed(logger, ex, module.ModuleId);
        }
    }

    private async Task<ModuleHealth> CheckAsync(ISecurityModule module, CancellationToken cancellationToken)
    {
        if (IsBlockedByLicense(module, out var feature))
        {
            var minimum = EditionCatalog.NameOf(EditionCatalog.MinimumEditionFor(feature));
            var current = EditionCatalog.NameOf(_license!.GetStatus().EffectiveEdition);
            return new ModuleHealth(module.ModuleId, module.Version, ModuleStatus.NotLicensed, clock.UtcNow,
                $"Non inclus dans l'édition {current} : nécessite l'édition {minimum} ou supérieure.");
        }

        try
        {
            var health = await module.GetHealthAsync(cancellationToken).WaitAsync(ModuleTimeout, cancellationToken).ConfigureAwait(false);
            if (health.ModuleId != module.ModuleId)
            {
                return new ModuleHealth(module.ModuleId, module.Version, ModuleStatus.Faulted, clock.UtcNow, "Rapport de santé incohérent.");
            }

            return health;
        }
        catch (TimeoutException)
        {
            return new ModuleHealth(module.ModuleId, module.Version, ModuleStatus.Faulted, clock.UtcNow, "Délai de vérification dépassé.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            await RecordErrorAsync(module.ModuleId, "HEALTH_CHECK_FAILED", ex, cancellationToken).ConfigureAwait(false);
            return new ModuleHealth(module.ModuleId, module.Version, ModuleStatus.Faulted, clock.UtcNow, "La vérification de santé a échoué.");
        }
    }

    private async Task OnStatusChangedAsync(ModuleHealth previous, ModuleHealth current, CancellationToken cancellationToken)
    {
        var level = current.Status is ModuleStatus.Faulted ? LogLevelKind.Error
            : current.Status is ModuleStatus.Degraded ? LogLevelKind.Warning
            : LogLevelKind.Information;
        await journal.WriteAsync(level, LogCategory.Service, NotificationTypes.EngineHealthChanged,
            $"{current.ModuleId} : {previous.Status} → {current.Status}. {current.Message}", cancellationToken).ConfigureAwait(false);
        await notifications.PublishAsync(NotificationTypes.EngineHealthChanged,
            new EngineHealthChangedEvent(current.ModuleId, previous.Status, current.Status, current.Message), cancellationToken).ConfigureAwait(false);
    }

    private async Task PersistAsync(ModuleHealth health, CancellationToken cancellationToken)
    {
        try
        {
            await engineStates.UpsertAsync(
                new EngineState
                {
                    ModuleId = health.ModuleId,
                    Version = health.Version,
                    Status = health.Status,
                    Message = health.Message,
                    CheckedAt = health.CheckedAt,
                    LastHealthyAt = health.Status == ModuleStatus.Healthy ? health.CheckedAt : null,
                },
                cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // La supervision continue même si la base est momentanément indisponible.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogPersistFailed(logger, ex, health.ModuleId);
        }
    }

    private async Task RecordErrorAsync(string moduleId, string code, Exception exception, CancellationToken cancellationToken)
    {
        try
        {
            await engineStates.AddErrorAsync(
                new EngineError { ModuleId = moduleId, ErrorCode = code, Message = exception.Message, Details = exception.ToString(), OccurredAt = clock.UtcNow },
                cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogPersistFailed(logger, ex, moduleId);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Initialisation du module {ModuleId} en échec")]
    private static partial void LogModuleInitFailed(ILogger logger, Exception exception, string moduleId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Module {ModuleId} non démarré : fonctionnalité {Feature} non incluse dans l'édition")]
    private static partial void LogModuleNotLicensed(ILogger logger, string moduleId, LicenseFeature feature);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Arrêt du module {ModuleId} en échec")]
    private static partial void LogModuleShutdownFailed(ILogger logger, Exception exception, string moduleId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Impossible d'enregistrer l'état du module {ModuleId}")]
    private static partial void LogPersistFailed(ILogger logger, Exception exception, string moduleId);
}
