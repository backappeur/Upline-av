using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Protection.Realtime;

/// <summary>
/// Analyse automatique des lecteurs amovibles à leur insertion. Non implémentée à ce stade :
/// le module se déclare « Unavailable ». L'analyse manuelle d'un lecteur reste possible.
/// </summary>
public sealed class RemovableDriveProtectionModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "protection.removable";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Protection;

    public override string PlannedRelease => "V4.0";
}
