using Upline.Security.Agent.Communication.Server;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Runtime;

/// <summary>Module réel : l'agent lui-même.</summary>
public sealed class AgentCoreModule(IClock clock) : ISecurityModule
{
    public string ModuleId => "agent.core";

    public string Version => ProductInfo.Version.ToString(3);

    public ModuleCategory Category => ModuleCategory.Core;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new ModuleHealth(ModuleId, Version, ModuleStatus.Healthy, clock.UtcNow, "Service en cours d'exécution."));

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>Module réel : base SQLite (connexion et migrations).</summary>
public sealed class DatabaseModule(IDatabaseHealthProbe probe, IClock clock) : ISecurityModule
{
    public string ModuleId => "data.sqlite";

    public string Version => "1.0.0";

    public ModuleCategory Category => ModuleCategory.Data;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var (available, _, pending, message) = await probe.ProbeAsync(cancellationToken).ConfigureAwait(false);
        var status = !available ? ModuleStatus.Faulted : pending > 0 ? ModuleStatus.Degraded : ModuleStatus.Healthy;
        return new ModuleHealth(ModuleId, Version, status, clock.UtcNow, message);
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

/// <summary>Module réel : serveur Named Pipe.</summary>
public sealed class CommunicationModule(PipeServerStatus server, IClock clock) : ISecurityModule
{
    public string ModuleId => "agent.communication";

    public string Version => "1.0.0";

    public ModuleCategory Category => ModuleCategory.Communication;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken) =>
        Task.FromResult(server.IsListening
            ? new ModuleHealth(ModuleId, Version, ModuleStatus.Healthy, clock.UtcNow, $"Named Pipe à l'écoute, {server.ConnectedClients} client(s) connecté(s).")
            : new ModuleHealth(ModuleId, Version, ModuleStatus.Starting, clock.UtcNow, "Named Pipe pas encore ouvert."));

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
