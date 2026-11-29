using Upline.Security.Common;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Scanner.FileSystem;

/// <summary>
/// Énumération du système de fichiers : exclusions, fichiers verrouillés, accès refusés.
/// Non implémenté dans V1.0 Foundation : le module se déclare « Unavailable ».
/// </summary>
public sealed class FileSystemEnumeratorModule(IClock clock) : PlannedModuleBase(clock)
{
    public const string Id = "scanner.filesystem";

    public override string ModuleId => Id;

    public override ModuleCategory Category => ModuleCategory.Scanning;

    public override string PlannedRelease => "V2.0";
}
