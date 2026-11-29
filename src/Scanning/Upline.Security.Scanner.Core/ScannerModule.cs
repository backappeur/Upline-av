using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Scanner.Core;

/// <summary>
/// Orchestrateur d'analyses : rapide, complète, personnalisée, fichier, support amovible.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class ScannerModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "scanner.core";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Scanning;

    public override string PlannedRelease => "V2.0";
}
