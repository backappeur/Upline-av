using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Detection.Core;

/// <summary>
/// Moteur central de détection : orchestration des moteurs et normalisation des résultats.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class DetectionCoreModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "detection.core";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Detection;

    public override string PlannedRelease => "V2.0";
}
