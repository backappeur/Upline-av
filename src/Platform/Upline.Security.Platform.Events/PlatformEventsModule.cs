using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Platform.Events;

/// <summary>
/// Événements Windows : ETW et Windows Event Log.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class PlatformEventsModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "platform.events";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Platform;

    public override string PlannedRelease => "V3.0";
}
