using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Updates.Verification;

/// <summary>
/// Vérification des paquets : manifeste, signature ECDSA, SHA-256, compatibilité.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class UpdateVerificationModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "updates.verification";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Updates;

    public override string PlannedRelease => "V2.0";
}
