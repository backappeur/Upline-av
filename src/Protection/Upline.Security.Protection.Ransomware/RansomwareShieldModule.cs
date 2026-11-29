using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Protection.Ransomware;

/// <summary>
/// Surveillance comportementale anti-ransomware.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class RansomwareShieldModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "protection.ransomware";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Protection;

    public override string PlannedRelease => "V4.0";
}
