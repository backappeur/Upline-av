using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Protection.Ransomware;

/// <summary>
/// Surveillance comportementale anti-ransomware.
/// Non implémenté à ce stade : le module se déclare « Unavailable ».
/// </summary>
public sealed class RansomwareShieldModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "protection.ransomware";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Protection;

    public override string PlannedRelease => "V4.0";
}
