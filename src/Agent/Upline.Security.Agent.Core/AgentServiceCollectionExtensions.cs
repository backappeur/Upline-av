using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Adapters;
using Upline.Security.Agent.Core.Handlers;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Agent.Core.Runtime;
using Upline.Security.Common;
using Upline.Security.Contracts.Configuration;
using Upline.Security.Contracts.Modules;
using Upline.Security.Data.Repositories;
using Upline.Security.Protection.Quarantine;
using Upline.Security.Scanner.Core;
using Upline.Security.Scanner.Scheduler;

namespace Upline.Security.Agent.Core;

public static class AgentServiceCollectionExtensions
{
    /// <summary>
    /// Assemble le cœur de l'agent. Les modules métier et la couche plateforme sont
    /// enregistrés par la racine de composition (Agent.Service) via leurs interfaces.
    /// </summary>
    public static IServiceCollection AddUplineAgentCore(this IServiceCollection services, AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var paths = options.ResolvePaths();

        services.AddSingleton(options);
        services.TryAddSingleton<IClock>(SystemClock.Instance);
        services.AddSingleton<AgentRuntime>();
        services.AddUplineData(paths.DatabaseFile);

        services.AddSingleton<ConfigurationService>();
        services.AddSingleton<IConfigurationService>(sp => sp.GetRequiredService<ConfigurationService>());
        services.AddSingleton<IActivityJournal, ActivityJournal>();
        services.AddSingleton<IRequestAuditor, RequestAuditor>();
        services.TryAddSingleton<IClientIdentityResolver, PipeClientIdentityResolver>();

        services.AddSingleton(new PipeServerOptions(options.PipeName, options.MaxPipeConnections));
        services.AddSingleton<RequestDispatcher>();
        services.AddSingleton<NamedPipeAgentServer>();
        services.AddSingleton<NotificationHub>();
        services.AddSingleton<PipeServerStatus>();
        services.AddSingleton<INotificationPublisher>(sp => sp.GetRequiredService<NotificationHub>());
        services.AddSingleton<ModuleHealthMonitor>();

        services.AddSingleton<ISecurityModule, AgentCoreModule>();
        services.AddSingleton<ISecurityModule, DatabaseModule>();
        services.AddSingleton<ISecurityModule, CommunicationModule>();

        services.AddSingleton<IRequestHandler, HealthGetHandler>();
        services.AddSingleton<IRequestHandler, ProtectionGetHandler>();
        services.AddSingleton<IRequestHandler, LogsQueryHandler>();
        services.AddSingleton<IRequestHandler, ThreatsListHandler>();
        services.AddSingleton<IRequestHandler, QuarantineListHandler>();
        services.AddSingleton<IRequestHandler, ScanStartHandler>();
        services.AddSingleton<IRequestHandler, ScanCancelHandler>();
        services.AddSingleton<IRequestHandler, ScanProgressHandler>();
        services.AddSingleton<IRequestHandler, QuarantineRestoreHandler>();
        services.AddSingleton<IRequestHandler, QuarantineDeleteHandler>();
        services.AddSingleton<IRequestHandler, ProtectionUpdateHandler>();
        services.AddSingleton<IRequestHandler, UpdatesCheckHandler>();
        services.AddSingleton<IRequestHandler, UpdatesApplyHandler>();
        services.AddSingleton<IRequestHandler, UpdatesGetHandler>();
        services.AddSingleton<IRequestHandler, UpdatesConfigureHandler>();
        services.AddSingleton<IRequestHandler, ScansListHandler>();
        services.AddSingleton<IRequestHandler, ScansReportHandler>();
        services.AddSingleton<IRequestHandler, ScheduleGetHandler>();
        services.AddSingleton<IRequestHandler, ScheduleUpdateHandler>();
        services.AddSingleton<IRequestHandler, ScheduleCreateHandler>();
        services.AddSingleton<IRequestHandler, ScheduleDeleteHandler>();
        services.AddSingleton<IRequestHandler, ExclusionsListHandler>();
        services.AddSingleton<IRequestHandler, ExclusionsAddHandler>();
        services.AddSingleton<IRequestHandler, ExclusionsUpdateHandler>();
        services.AddSingleton<IRequestHandler, ExclusionsRemoveHandler>();

        // Adaptateurs de persistance et de diffusion utilisés par le scanner, la quarantaine et le planificateur.
        services.AddSingleton<IScanStore, ScanStore>();
        services.AddSingleton<IScanSettingsProvider, ScanSettingsProvider>();

        // Exclusions : une seule source pour l'analyse et la protection en temps réel (IExclusionProvider).
        services.AddSingleton<ExclusionService>();
        services.AddSingleton<Contracts.Scanning.IExclusionProvider>(sp => sp.GetRequiredService<ExclusionService>());
        services.AddSingleton<IScanEventSink, ScanEventSink>();
        services.AddSingleton<IQuarantineStore, QuarantineStore>();
        services.AddSingleton<IScheduleStore, ScheduleStore>();
        services.AddSingleton<ScanReportReader>();
        services.AddSingleton<DetectionContentRecorder>();
        services.AddSingleton<IAgentStartupTask>(sp => sp.GetRequiredService<DetectionContentRecorder>());
        services.AddSingleton<Updates.Core.IUpdateStore, UpdateStore>();
        services.AddSingleton<Updates.Core.IUpdateSettingsStore, UpdateSettingsStore>();
        services.AddSingleton<Updates.Core.IUpdateEventSink, UpdateEventSink>();

        services.AddHostedService<AgentWorker>();
        return services;
    }
}
