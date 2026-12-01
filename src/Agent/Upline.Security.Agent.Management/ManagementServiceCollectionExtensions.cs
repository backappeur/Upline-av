using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;

namespace Upline.Security.Agent.Management;

public static class ManagementServiceCollectionExtensions
{
    /// <summary>
    /// Gestion centralisée. Toujours enregistrée (l'opération management.get répond « non configuré ») ;
    /// le service ne contacte une console que si <c>Upline:Agent:Management:ServerUrl</c> est renseigné.
    /// </summary>
    public static IServiceCollection AddUplineManagement(this IServiceCollection services)
    {
        services.AddSingleton(sp => sp.GetRequiredService<AgentOptions>().Management);
        services.AddSingleton<ManagementState>();
        services.AddSingleton<ManagementCredentialStore>();
        services.TryAddSingleton<IManagementTransport>(sp => new ManagementHttpTransport(sp.GetRequiredService<ManagementOptions>()));
        services.AddSingleton<LocalOperations>();
        services.AddSingleton<DeviceReportBuilder>();
        services.AddSingleton<PolicyApplier>();
        services.AddSingleton<CommandExecutor>();
        services.AddSingleton<IRequestHandler, ManagementGetHandler>();
        services.AddSingleton<ManagementWorker>();
        services.AddHostedService(sp => sp.GetRequiredService<ManagementWorker>());
        return services;
    }
}
