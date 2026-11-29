using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Detection.Scoring;

/// <summary>
/// Corrélation et score de confiance des résultats des moteurs.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class DetectionScoringModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "detection.scoring";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Detection;

    public override string PlannedRelease => "V2.0";
}
