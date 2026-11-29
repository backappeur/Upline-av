using Upline.Security.Common;

namespace Upline.Security.Contracts.Modules;

/// <summary>
/// Module déclaré dans l'architecture mais pas encore implémenté.
/// Il se signale toujours comme <see cref="ModuleStatus.Unavailable"/> : aucune
/// fonctionnalité n'est simulée et l'interface ne peut pas le présenter comme actif.
/// </summary>
public abstract class PlannedModuleBase : ISecurityModule
{
    private readonly IClock _clock;

    protected PlannedModuleBase(IClock clock)
    {
        _clock = clock;
    }

    public abstract string ModuleId { get; }

    public abstract ModuleCategory Category { get; }

    public abstract string PlannedRelease { get; }

    public string Version => "0.0.0";

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new ModuleHealth(
            ModuleId,
            Version,
            ModuleStatus.Unavailable,
            _clock.UtcNow,
            $"Non implémenté dans {ProductInfo.ReleaseName}. Prévu pour {PlannedRelease}."));

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
