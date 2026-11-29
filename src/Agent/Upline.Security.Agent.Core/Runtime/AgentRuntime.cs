using Upline.Security.Common;

namespace Upline.Security.Agent.Core.Runtime;

/// <summary>Informations d'exécution de l'agent.</summary>
public sealed class AgentRuntime(IClock clock)
{
    public DateTime StartedAt { get; private set; } = clock.UtcNow;

    public UplinePaths? Paths { get; private set; }

    public void MarkStarted(UplinePaths paths)
    {
        Paths = paths;
        StartedAt = clock.UtcNow;
    }
}

/// <summary>Création et protection (ACL) des répertoires de données, fournies par la couche plateforme.</summary>
public interface IDataDirectoryProvisioner
{
    void Provision(UplinePaths paths);
}

/// <summary>Tâche exécutée une fois au démarrage, après l'initialisation des modules. Un échec est journalisé, jamais bloquant.</summary>
public interface IAgentStartupTask
{
    string Name { get; }

    Task RunAsync(CancellationToken cancellationToken);
}
