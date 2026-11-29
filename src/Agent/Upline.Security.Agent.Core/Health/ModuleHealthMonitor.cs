using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Data.Models;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Health;

/// <summary>
/// Orchestration du cycle de vie des modules et supervision de leur santé.
/// Un module qui échoue, dépasse son délai ou lève une exception est marqué Faulted.
/// </summary>
public sealed partial class ModuleHealthMonitor(
    IEnumerable<ISecurityModule> modules,
    IEngineStateRepository engineStates,
    IActivityJournal journal,
    INotificationPublisher notifications,
    IClock clock,
    ILogger<ModuleHealthMonitor> logger)
{
    private static readonly TimeSpan ModuleTimeout = TimeSpan.FromSeconds(5);
    private readonly List<ISecurityModule> _modules = modules.OrderBy(m => m.Category).ThenBy(m => m.ModuleId, StringComparer.Ordinal).ToList();
    private readonly ConcurrentDictionary<string, ModuleHealth> _last = new(StringComparer.Ordinal);

    public IReadOnlyList<ISecurityModule> Modules => _modules;

    public async Task InitializeAllAsync(CancellationToken cancellationToken)
    {
        foreach (var module in _modules)
        {
            try
            {
                await module.InitializeAsync(cancellationToken).WaitAsync(ModuleTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                LogModuleInitFailed(logger, ex, module.ModuleId);
                await RecordErrorAsync(module.ModuleId, "INIT_FAILED", ex, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task ShutdownAllAsync(CancellationToken cancellationToken)
    {
        foreach (var module in Enumerable.Reverse(_modules))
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

    private async Task<ModuleHealth> CheckAsync(ISecurityModule module, CancellationToken cancellationToken)
    {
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "Arrêt du module {ModuleId} en échec")]
    private static partial void LogModuleShutdownFailed(ILogger logger, Exception exception, string moduleId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Impossible d'enregistrer l'état du module {ModuleId}")]
    private static partial void LogPersistFailed(ILogger logger, Exception exception, string moduleId);
}
