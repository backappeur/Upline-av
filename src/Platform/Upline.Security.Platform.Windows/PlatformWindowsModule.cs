using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;

namespace Upline.Security.Platform.Windows;

/// <summary>Module réel : sain lorsque les informations du système ont pu être lues.</summary>
public sealed class PlatformWindowsModule(IPlatformInfoProvider platform, IClock clock) : ISecurityModule
{
    public const string Id = "platform.windows";

    public string ModuleId => Id;

    public string Version => "1.0.0";

    public ModuleCategory Category => ModuleCategory.Platform;

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        _ = platform.GetPlatformInfo();
        return Task.CompletedTask;
    }

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var info = platform.GetPlatformInfo();
        var health = info.ProductType switch
        {
            WindowsProductType.Client or WindowsProductType.Server =>
                new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, $"{info.ProductName} ({info.BuildNumber}), {info.ProductType}."),
            WindowsProductType.NonWindows =>
                new ModuleHealth(Id, Version, ModuleStatus.Degraded, clock.UtcNow, $"Système non Windows ({info.OsDescription}) : mode développement uniquement."),
            _ =>
                new ModuleHealth(Id, Version, ModuleStatus.Degraded, clock.UtcNow, "Édition Windows non identifiée."),
        };
        return Task.FromResult(health);
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
