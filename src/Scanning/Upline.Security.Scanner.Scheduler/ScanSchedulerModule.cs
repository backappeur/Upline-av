using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Scanner.Scheduler;

/// <summary>
/// Planification des analyses.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class ScanSchedulerModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "scanner.scheduler";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Scanning;

    public override string PlannedRelease => "V2.0";
}
