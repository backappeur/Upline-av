using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Upline.Security.Cryptography;
using Upline.Security.Agent.Core.Runtime;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;
using Upline.Security.Detection.Core;
using Upline.Security.Detection.Heuristics;
using Upline.Security.Detection.Scoring;
using Upline.Security.Detection.Signatures;
using Upline.Security.Detection.Yara;
using Upline.Security.Platform.Windows;
using Upline.Security.Contracts.Protection;
using Upline.Security.Protection.Quarantine;
using Upline.Security.Protection.Ransomware;
using Upline.Security.Protection.Ransomware.Windows;
using Upline.Security.Scanner.Core;
using Upline.Security.Scanner.FileSystem;
using Upline.Security.Scanner.Scheduler;
using Upline.Security.Contracts.Updates;
using Upline.Security.Updates.Core;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Agent.Service;

/// <summary>Racine de composition : enregistre les modules et la couche plateforme.</summary>
public static class ModuleRegistration
{
    public static IServiceCollection AddUplineModules(this IServiceCollection services)
    {
        services.AddSingleton<IPlatformInfoProvider, WindowsPlatformInfoProvider>();
        services.AddSingleton<IDataDirectoryProvisioner, WindowsDataDirectoryProvisioner>();

        // Modules réels.
        services.AddSingleton<ISecurityModule, PlatformWindowsModule>();
        services.AddUplineAntivirusEngine();
        services.AddUplineRansomwareShield();

        // Modules déclarés, non implémentés à ce stade : ils se déclarent "Unavailable".
        services.AddSingleton<ISecurityModule, Protection.Realtime.RealtimeProtectionModule>();
        services.AddSingleton<ISecurityModule, Protection.Realtime.RemovableDriveProtectionModule>();
        services.AddSingleton<ISecurityModule, Platform.Events.PlatformEventsModule>();
        services.AddSingleton<ISecurityModule, Platform.AMSI.AmsiModule>();
        services.AddSingleton<ISecurityModule, Platform.SecurityCenter.SecurityCenterModule>();
        return services;
    }

    /// <summary>
    /// Moteur antivirus V2.0 : contenus signés, moteurs de détection, corrélation, scanner,
    /// quarantaine chiffrée et planificateur. Chaque composant est enregistré une seule fois et
    /// exposé à la fois par son interface métier et comme <see cref="ISecurityModule"/>.
    /// </summary>
    public static IServiceCollection AddUplineAntivirusEngine(this IServiceCollection services)
    {
        services.AddSingleton(sp => sp.GetRequiredService<Configuration.AgentOptions>().ResolvePaths());
        services.TryAddSingleton(TrustedPublisherKeys.Ring);
        services.AddSingleton(sp => new DetectionPaths(sp.GetRequiredService<UplinePaths>().Signatures));
        services.AddSingleton(sp =>
        {
            var paths = sp.GetRequiredService<UplinePaths>();
            return new QuarantinePaths(paths.Quarantine, Path.Combine(paths.Config, "quarantine.key"));
        });
        services.AddSingleton(sp =>
        {
            // Le scanner ne doit jamais analyser (ni mettre en quarantaine) ses propres données.
            var paths = sp.GetRequiredService<UplinePaths>();
            return new ScanEnvironment([paths.Root, paths.Quarantine]);
        });

        services.AddSingleton<SignatureStore>();
        services.AddSingleton<IKnownGoodProvider>(sp => sp.GetRequiredService<SignatureStore>());
        AddEngine<HashSignatureEngine>(services);
        AddEngine<PatternSignatureEngine>(services);
        AddEngine<YaraEngine>(services);
        AddEngine<HeuristicEngine>(services);

        services.AddSingleton<DetectionScorer>();
        services.AddSingleton<IDetectionScorer>(sp => sp.GetRequiredService<DetectionScorer>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<DetectionScorer>());

        services.AddSingleton<DetectionPipeline>();
        services.AddSingleton<IFileAnalyzer>(sp => sp.GetRequiredService<DetectionPipeline>());
        services.AddSingleton<IDetectionContentProvider>(sp => sp.GetRequiredService<DetectionPipeline>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<DetectionPipeline>());

        services.AddSingleton<QuarantineService>();
        services.AddSingleton<IQuarantineService>(sp => sp.GetRequiredService<QuarantineService>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<QuarantineService>());

        services.AddSingleton<ScanService>();
        services.AddSingleton<IScanService>(sp => sp.GetRequiredService<ScanService>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<ScanService>());
        services.AddSingleton<ISecurityModule, FileSystemEnumeratorModule>();

        services.AddSingleton<ScanScheduler>();
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<ScanScheduler>());

        services.AddUplineUpdates();
        return services;
    }

    /// <summary>
    /// Mises à jour V2.1 : pipeline vérifié (manifeste signé, signature, SHA-256, compatibilité,
    /// installation contrôlée, autocontrôle, retour arrière) pour la base de signatures et les règles YARA.
    /// </summary>
    public static IServiceCollection AddUplineUpdates(this IServiceCollection services)
    {
        services.AddSingleton(sp =>
        {
            var paths = sp.GetRequiredService<UplinePaths>();
            return new UpdateEnvironment(Path.Combine(paths.Updates, "staging"), Path.Combine(paths.Updates, "backup"), ProductInfo.Version);
        });
        services.AddSingleton<IUpdateFeedFactory, UpdateFeedFactory>();
        services.AddSingleton<IUpdatableContent, SignatureContentUpdater>();
        services.AddSingleton<IUpdatableContent, YaraContentUpdater>();
        services.AddSingleton<UpdateService>();
        services.AddSingleton<IUpdateService>(sp => sp.GetRequiredService<UpdateService>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<UpdateService>());
        services.AddSingleton<ISecurityModule, UpdateVerificationModule>();
        return services;
    }

    /// <summary>
    /// Bouclier anti-ransomware : surveillance noyau (ETW) des dossiers protégés, détection des
    /// chiffrements massifs, blocage du processus responsable et quarantaine de son exécutable.
    /// </summary>
    public static IServiceCollection AddUplineRansomwareShield(this IServiceCollection services)
    {
        services.AddSingleton(sp =>
        {
            var paths = sp.GetRequiredService<UplinePaths>();
            var options = sp.GetRequiredService<Configuration.AgentOptions>();
            return new RansomwareEnvironment(
                [paths.Root, AppContext.BaseDirectory],
                "UplineSecurity-RansomwareShield-" + options.PipeName,
                RansomwareDefaults.SuggestedFolders);
        });
        services.AddSingleton<IFileActivitySource>(sp => new EtwFileActivitySource(sp.GetRequiredService<RansomwareEnvironment>().SessionName));
        services.AddSingleton<IProcessController, WindowsProcessController>();
        services.AddSingleton<RansomwareShieldService>();
        services.AddSingleton<IRansomwareShield>(sp => sp.GetRequiredService<RansomwareShieldService>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<RansomwareShieldService>());
        return services;
    }

    private static void AddEngine<T>(IServiceCollection services)
        where T : class, IDetectionEngine, ISecurityModule
    {
        services.AddSingleton<T>();
        services.AddSingleton<IDetectionEngine>(sp => sp.GetRequiredService<T>());
        services.AddSingleton<ISecurityModule>(sp => sp.GetRequiredService<T>());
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
