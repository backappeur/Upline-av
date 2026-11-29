namespace Upline.Security.Contracts.Modules;

/// <summary>Contrat de cycle de vie commun à tous les modules orchestrés par l'agent.</summary>
public interface ISecurityModule
{
    /// <summary>Identifiant stable, ex. "detection.signatures".</summary>
    string ModuleId { get; }

    string Version { get; }

    ModuleCategory Category { get; }

    /// <summary>Version du produit prévue pour ce module s'il n'est pas encore implémenté, sinon null.</summary>
    string? PlannedRelease => null;

    Task InitializeAsync(CancellationToken cancellationToken);

    Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken);

    Task ShutdownAsync(CancellationToken cancellationToken);
}
