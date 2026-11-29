using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Updates.Core;

/// <summary>
/// Gestionnaire de mises à jour : agent, moteurs, signatures, règles YARA.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class UpdateManagerModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "updates.core";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Updates;

    public override string PlannedRelease => "V2.0";
}
