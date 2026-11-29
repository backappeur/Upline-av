using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Platform.AMSI;

/// <summary>
/// Intégration AMSI (Antimalware Scan Interface).
/// Non implémenté à ce stade : le module se déclare « Unavailable ».
/// </summary>
public sealed class AmsiModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "platform.amsi";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Platform;

    public override string PlannedRelease => "V4.0";
}
