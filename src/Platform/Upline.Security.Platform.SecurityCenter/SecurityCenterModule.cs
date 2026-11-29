using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Platform.SecurityCenter;

/// <summary>
/// Lecture de l'état de Windows Security Center et de Microsoft Defender (jamais de désactivation).
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class SecurityCenterModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "platform.securitycenter";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Platform;

    public override string PlannedRelease => "V4.0";
}
