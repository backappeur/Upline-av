using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Detection.Heuristics;

/// <summary>
/// Moteur heuristique : indicateurs suspects, jamais des preuves.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class HeuristicEngineModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "detection.heuristics";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Detection;

    public override string PlannedRelease => "V2.0";
}
