using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Protection.Quarantine;

/// <summary>
/// Quarantaine sécurisée : isolation, restauration contrôlée, suppression.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class QuarantineModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "protection.quarantine";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Protection;

    public override string PlannedRelease => "V2.0";
}
