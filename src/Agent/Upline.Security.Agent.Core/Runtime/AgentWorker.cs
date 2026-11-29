using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Configuration;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Data.Local;

namespace Upline.Security.Agent.Core.Runtime;

/// <summary>
/// Cœur du service : provisionne les répertoires, crée/migre la base SQLite, initialise
/// les modules, ouvre le Named Pipe puis supervise la santé jusqu'à l'arrêt.
/// Fonctionne sans aucune interface connectée.
/// </summary>
public sealed partial class AgentWorker(
    AgentOptions options,
    AgentRuntime runtime,
    IDataDirectoryProvisioner provisioner,
    IDbContextFactory<UplineDbContext> dbFactory,
    ModuleHealthMonitor monitor,
    NamedPipeAgentServer pipeServer,
    INotificationPublisher notifications,
    IActivityJournal journal,
    IConfigurationService configuration,
    IEnumerable<IAgentStartupTask> startupTasks,
    ILogger<AgentWorker> logger) : BackgroundService
{
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        var errors = options.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException("Configuration de l'agent invalide : " + string.Join(" ", errors));
        }

        var paths = options.ResolvePaths();
        provisioner.Provision(paths);
        LogDataRoot(logger, paths.Root);

        await using (var db = await dbFactory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false))
        {
            var applied = await DatabaseInitializer.MigrateAsync(db, cancellationToken).ConfigureAwait(false);
            LogMigrations(logger, applied.Count, paths.DatabaseFile);
        }

        runtime.MarkStarted(paths);
        await configuration.ReloadAsync(cancellationToken).ConfigureAwait(false);
        await monitor.InitializeAllAsync(cancellationToken).ConfigureAwait(false);
        foreach (var task in startupTasks)
        {
            try
            {
                await task.RunAsync(cancellationToken).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // Une tâche de démarrage secondaire ne doit pas empêcher le service de démarrer.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogStartupTaskFailed(logger, ex, task.Name);
            }
        }

        await pipeServer.StartAsync(cancellationToken).ConfigureAwait(false);
        await monitor.CheckAllAsync(cancellationToken).ConfigureAwait(false);

        await journal.WriteAsync(LogLevelKind.Information, LogCategory.Service, NotificationTypes.AgentStarted,
            $"{ProductInfo.ServiceDisplayName} {ProductInfo.Version.ToString(3)} démarré ({ProductInfo.ReleaseName}).", cancellationToken).ConfigureAwait(false);

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var seconds = await GetHealthIntervalAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(seconds), stoppingToken).ConfigureAwait(false);
                await monitor.CheckAllAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // La boucle de supervision ne doit jamais s'arrêter sur une erreur ponctuelle.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogHealthLoopError(logger, ex);
                await notifications.PublishAsync(NotificationTypes.ServiceError, new ServiceErrorEvent(ErrorCodes.InternalError, "Erreur de supervision des modules."), CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            await notifications.PublishAsync(NotificationTypes.AgentStopped, new AgentLifecycleEvent(ProductInfo.Version.ToString(3), "Arrêt du service."), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await pipeServer.StopAsync().ConfigureAwait(false);
            await monitor.ShutdownAllAsync(cancellationToken).ConfigureAwait(false);
            await journal.WriteAsync(LogLevelKind.Information, LogCategory.Service, NotificationTypes.AgentStopped,
                $"{ProductInfo.ServiceDisplayName} arrêté.", CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async Task<int> GetHealthIntervalAsync(CancellationToken cancellationToken)
    {
        try
        {
            var value = await configuration.GetAsync(SettingKeys.HealthCheckIntervalSeconds, cancellationToken).ConfigureAwait(false);
            return int.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
        }
#pragma warning disable CA1031
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return 30;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Répertoire de données : {Root}")]
    private static partial void LogDataRoot(ILogger logger, string root);

    [LoggerMessage(Level = LogLevel.Information, Message = "Base SQLite prête ({Count} migration(s) appliquée(s)) : {File}")]
    private static partial void LogMigrations(ILogger logger, int count, string file);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Tâche de démarrage {Name} en échec")]
    private static partial void LogStartupTaskFailed(ILogger logger, Exception exception, string name);

    [LoggerMessage(Level = LogLevel.Error, Message = "Erreur dans la boucle de supervision")]
    private static partial void LogHealthLoopError(ILogger logger, Exception exception);
}
