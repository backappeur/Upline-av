using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Detection.Yara;

/// <summary>
/// Moteur YARA : chargement, validation et exécution des règles.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class YaraEngineModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "detection.yara";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Detection;

    public override string PlannedRelease => "V2.0";
}
