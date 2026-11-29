using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Cryptography;

namespace Upline.Security.Updates.Verification;

/// <summary>
/// Vérification des paquets de mise à jour : manifeste signé, signature ECDSA P-256 de chaque
/// paquet, SHA-256, taille et compatibilité. Sain dès qu'au moins une clé de confiance est chargée.
/// </summary>
public sealed class UpdateVerificationModule(IClock clock, TrustedKeyRing? keys = null) : ISecurityModule
{
    public const string Id = "updates.verification";

    private readonly TrustedKeyRing _keys = keys ?? TrustedPublisherKeys.Ring;

    public string ModuleId => Id;

    public string Version => "2.1.0";

    public ModuleCategory Category => ModuleCategory.Updates;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var health = _keys.KeyIds.Count > 0
            ? new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, $"ECDSA P-256 / SHA-256 ; clé(s) de confiance : {string.Join(", ", _keys.KeyIds)}.")
            : new ModuleHealth(Id, Version, ModuleStatus.Faulted, clock.UtcNow, "Aucune clé de confiance : aucune mise à jour ne peut être vérifiée.");
        return Task.FromResult(health);
    }
}
