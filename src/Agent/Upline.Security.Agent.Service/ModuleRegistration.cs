using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Core.Runtime;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;
using Upline.Security.Platform.Windows;

namespace Upline.Security.Agent.Service;

/// <summary>Racine de composition : enregistre les modules et la couche plateforme.</summary>
public static class ModuleRegistration
{
    public static IServiceCollection AddUplineModules(this IServiceCollection services)
    {
        services.AddSingleton<IPlatformInfoProvider, WindowsPlatformInfoProvider>();
        services.AddSingleton<IDataDirectoryProvisioner, WindowsDataDirectoryProvisioner>();

        // Module réel.
        services.AddSingleton<ISecurityModule, PlatformWindowsModule>();

        // Modules déclarés, non implémentés en V1.0 : ils se déclarent "Unavailable".
        services.AddSingleton<ISecurityModule, Detection.Core.DetectionCoreModule>();
        services.AddSingleton<ISecurityModule, Detection.Signatures.SignatureEngineModule>();
        services.AddSingleton<ISecurityModule, Detection.Yara.YaraEngineModule>();
        services.AddSingleton<ISecurityModule, Detection.Heuristics.HeuristicEngineModule>();
        services.AddSingleton<ISecurityModule, Detection.Scoring.DetectionScoringModule>();
        services.AddSingleton<ISecurityModule, Scanner.Core.ScannerModule>();
        services.AddSingleton<ISecurityModule, Scanner.FileSystem.FileSystemEnumeratorModule>();
        services.AddSingleton<ISecurityModule, Scanner.Scheduler.ScanSchedulerModule>();
        services.AddSingleton<ISecurityModule, Protection.Realtime.RealtimeProtectionModule>();
        services.AddSingleton<ISecurityModule, Protection.Ransomware.RansomwareShieldModule>();
        services.AddSingleton<ISecurityModule, Protection.Quarantine.QuarantineModule>();
        services.AddSingleton<ISecurityModule, Platform.Events.PlatformEventsModule>();
        services.AddSingleton<ISecurityModule, Platform.AMSI.AmsiModule>();
        services.AddSingleton<ISecurityModule, Platform.SecurityCenter.SecurityCenterModule>();
        services.AddSingleton<ISecurityModule, Updates.Core.UpdateManagerModule>();
        services.AddSingleton<ISecurityModule, Updates.Verification.UpdateVerificationModule>();
        return services;
    }
}

/// <summary>Crée les répertoires de ProgramData et applique les ACL restrictives sous Windows.</summary>
public sealed class WindowsDataDirectoryProvisioner(Configuration.AgentOptions options) : IDataDirectoryProvisioner
{
    public void Provision(UplinePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        DirectoryHardening.EnsureDirectories(paths.AllDirectories, options.HardenDataDirectories);
    }
}
