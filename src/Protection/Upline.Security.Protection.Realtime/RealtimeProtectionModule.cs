using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Protection.Realtime;

/// <summary>
/// Protection temps réel (surveillance en mode utilisateur, sans garanties d'un minifiltre).
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class RealtimeProtectionModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "protection.realtime";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Protection;

    public override string PlannedRelease => "V3.0";
}
