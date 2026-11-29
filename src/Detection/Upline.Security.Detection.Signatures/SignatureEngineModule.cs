using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Detection.Signatures;

/// <summary>
/// Moteur de signatures et SHA-256 : identification des menaces connues.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class SignatureEngineModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "detection.signatures";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Detection;

    public override string PlannedRelease => "V2.0";
}
