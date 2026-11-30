using Microsoft.EntityFrameworkCore;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;
using Upline.Security.Protection.Realtime;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>
/// Protection en temps réel (V3.0) sur l'agent complet : un dossier réel est surveillé, le fichier
/// de test EICAR (inoffensif) y est écrit et doit être isolé sans aucune action de l'utilisateur.
/// </summary>
public class RealtimeEndToEndTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static async Task WaitUntilAsync(Func<bool> condition, string because)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                Assert.Fail($"Délai dépassé : {because}");
            }

            await Task.Delay(100);
        }
    }

    private static Task<RealtimeStatusDto> StatusAsync(AgentPipeClient client) =>
        client.SendAsync<RealtimeStatusDto>(Operations.RealtimeGet, null, CancellationToken.None);

    [Fact]
    public async Task Created_eicar_file_is_quarantined_immediately_and_reported()
    {
        var watched = TestSamples.CreateTempDirectory();
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.StandardUser, realtimeRoots: [watched]);
        await using var client = await agent.ConnectAsync();
        var notifications = new List<LocalNotification>();
        client.NotificationReceived += (_, n) =>
        {
            lock (notifications)
            {
                notifications.Add(n);
            }
        };

        var status = await StatusAsync(client);
        Assert.Equal(RealtimeState.Active, status.State);
        var root = Assert.Single(status.WatchedPaths);
        Assert.True(root.IsActive);
        Assert.True(root.IsDefault);

        var eicar = Path.Combine(watched, "telechargement", "facture.com");
        var clean = Path.Combine(watched, "telechargement", "notes.txt");
        var script = Path.Combine(watched, "telechargement", "chargeur.ps1");
        Directory.CreateDirectory(Path.GetDirectoryName(eicar)!);
        await File.WriteAllBytesAsync(clean, TestSamples.CleanText);
        await File.WriteAllBytesAsync(script, TestSamples.SuspiciousScript);
        await File.WriteAllBytesAsync(eicar, TestSamples.Eicar);

        await WaitUntilAsync(() => !File.Exists(eicar), "le fichier EICAR doit être isolé automatiquement");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        // Détection confirmée isolée ; soupçon signalé mais intact ; fichier sain intact.
        Assert.True(File.Exists(script));
        Assert.True(File.Exists(clean));

        var quarantine = await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None);
        var item = Assert.Single(quarantine);
        Assert.Equal(QuarantineStatus.Isolated, item.Status);
        Assert.Equal(eicar, item.OriginalPath);

        var threats = await client.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(), CancellationToken.None);
        Assert.Contains(threats.Items, t => t.Status == DetectionStatus.Detected && t.Source == "Realtime" && t.ActionTaken == "Quarantined" && t.FilePath == eicar);
        Assert.Contains(threats.Items, t => t.Status == DetectionStatus.Suspicious && t.Source == "Realtime" && t.ActionTaken == "None");

        status = await StatusAsync(client);
        Assert.Equal(1, status.ThreatsBlocked);
        Assert.Equal(1, status.SuspiciousFound);
        Assert.Equal(1, status.TotalThreatsBlocked);
        Assert.True(status.FilesAnalyzed >= 2, $"{status.FilesAnalyzed} fichier(s) analysé(s)");
        Assert.NotNull(status.LastAnalysisAt);
        var detection = Assert.Single(status.RecentDetections, d => d.Status == DetectionStatus.Detected);
        Assert.Equal(RealtimeTrigger.Created, detection.Trigger);
        Assert.Equal("Quarantined", detection.ActionTaken);

        // Le fichier texte n'est pas un type à risque : il n'est pas analysé en mode par défaut.
        await WaitUntilAsync(() => Notifications(NotificationTypes.ThreatQuarantined).Count == 1, "notification de quarantaine");
        var payload = PipeProtocol.Deserialize<ThreatEventNotification>(Notifications(NotificationTypes.ThreatQuarantined)[0].PayloadJson!)!;
        Assert.Equal("Realtime", payload.Source);
        Assert.Equal(Guid.Empty, payload.ScanId);
        Assert.True(payload.Quarantined);

        await using var db = agent.CreateDbContext();
        var logs = await db.ActivityLogs.ToListAsync();
        Assert.Contains(logs, l => l.EventType == "RealtimeThreatBlocked" && l.Message.Contains("à sa création", StringComparison.Ordinal));

        // Protection réellement opérationnelle : composant actif, niveau partiel (les autres arrivent en V4.0).
        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(ModuleStatus.Healthy, health.Modules.Single(m => m.ModuleId == RealtimeProtectionService.Id).Status);
        Assert.Equal(ProtectionLevel.Partial, health.ProtectionLevel);
        var protection = await client.SendAsync<ProtectionState>(Operations.ProtectionGet, null, CancellationToken.None);
        Assert.True(protection.Components.Single(c => c.Component == ProtectionComponent.RealtimeFileMonitoring).IsEnabled);

        List<LocalNotification> Notifications(string type)
        {
            lock (notifications)
            {
                return notifications.Where(n => n.EventType == type).ToList();
            }
        }
    }

    [Fact]
    public async Task Modified_and_renamed_files_are_analysed()
    {
        var watched = TestSamples.CreateTempDirectory();
        await using var agent = await TestAgentHost.StartAsync(realtimeRoots: [watched]);
        await using var client = await agent.ConnectAsync();

        // Un fichier sans extension à risque devient dangereux lorsqu'il est renommé en .com.
        var staged = Path.Combine(watched, "archive.dat");
        await File.WriteAllBytesAsync(staged, TestSamples.Eicar);
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);
        Assert.True(File.Exists(staged));

        var renamed = Path.Combine(watched, "archive.com");
        File.Move(staged, renamed);
        await WaitUntilAsync(() => !File.Exists(renamed), "le fichier renommé doit être isolé");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        // Un script sain modifié pour contenir la signature est isolé à sa modification.
        var script = Path.Combine(watched, "outil.bat");
        await File.WriteAllTextAsync(script, "@echo UPLINE\r\n");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);
        Assert.True(File.Exists(script));
        await File.WriteAllBytesAsync(script, TestSamples.Eicar);
        await WaitUntilAsync(() => !File.Exists(script), "le fichier modifié doit être isolé");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        var quarantine = await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None);
        Assert.Equal(2, quarantine.Count(q => q.Status == QuarantineStatus.Isolated));
    }

    [Fact]
    public async Task Executed_detected_program_is_stopped_then_quarantined()
    {
        var watched = TestSamples.CreateTempDirectory();
        var outside = TestSamples.CreateTempDirectory();
        var processes = new FakeProcessStartSource();
        await using var agent = await TestAgentHost.StartAsync(realtimeRoots: [watched], processStarts: processes);
        await using var client = await agent.ConnectAsync();

        // Fichier hors des dossiers surveillés : seule l'exécution peut le révéler.
        var program = Path.Combine(outside, "installateur.com");
        await File.WriteAllBytesAsync(program, TestSamples.Eicar);
        var status = await StatusAsync(client);
        Assert.True(status.ExecutionMonitoringActive);

        processes.RaiseStart(4242, program);
        await WaitUntilAsync(() => !File.Exists(program), "l'exécutable détecté doit être isolé");

        // Le fichier disparaît avant la fin du traitement (base, journal) : attendre que la file soit vide.
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        lock (processes.Terminated)
        {
            Assert.Contains((4242, program), processes.Terminated);
        }

        status = await StatusAsync(client);
        var detection = Assert.Single(status.RecentDetections);
        Assert.Equal(RealtimeTrigger.Executed, detection.Trigger);
        Assert.Equal("installateur.com", detection.ProcessName);

        await using var db = agent.CreateDbContext();
        Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == "RealtimeThreatBlocked" && l.Message.Contains("processus arrêté", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Execution_monitoring_failure_on_a_supported_platform_is_reported_as_degraded()
    {
        var processes = new FakeProcessStartSource(available: false, supported: true);
        await using var agent = await TestAgentHost.StartAsync(realtimeRoots: [TestSamples.CreateTempDirectory()], processStarts: processes);
        await using var client = await agent.ConnectAsync();

        var status = await StatusAsync(client);
        Assert.Equal(RealtimeState.Degraded, status.State);
        Assert.False(status.ExecutionMonitoringActive);
    }

    [Fact]
    public async Task Clean_program_execution_is_never_stopped()
    {
        var outside = TestSamples.CreateTempDirectory();
        var processes = new FakeProcessStartSource();
        await using var agent = await TestAgentHost.StartAsync(realtimeRoots: [TestSamples.CreateTempDirectory()], processStarts: processes);

        var program = Path.Combine(outside, "outil.exe");
        await File.WriteAllBytesAsync(program, TestSamples.CleanText);
        processes.RaiseStart(77, program);
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        Assert.True(File.Exists(program));
        Assert.Empty(processes.Terminated);
    }

    [Fact]
    public async Task Administrator_can_disable_and_reenable_and_changes_are_audited()
    {
        var watched = TestSamples.CreateTempDirectory();
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator, realtimeRoots: [watched]);
        await using var client = await agent.ConnectAsync();

        var disabled = await client.SendAsync<RealtimeStatusDto>(Operations.ProtectionUpdate, new ProtectionUpdateRequest(ProtectionComponent.RealtimeFileMonitoring, false), CancellationToken.None);
        Assert.Equal(RealtimeState.Disabled, disabled.State);
        Assert.False(disabled.Settings.Enabled);
        Assert.All(disabled.WatchedPaths, p => Assert.False(p.IsActive));

        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(ModuleStatus.Disabled, health.Modules.Single(m => m.ModuleId == RealtimeProtectionService.Id).Status);
        Assert.Equal(ProtectionLevel.NotAvailable, health.ProtectionLevel);

        // Désactivée : rien n'est analysé.
        var eicar = Path.Combine(watched, "eicar.com");
        await File.WriteAllBytesAsync(eicar, TestSamples.Eicar);
        await Task.Delay(1500);
        Assert.True(File.Exists(eicar));

        var enabled = await client.SendAsync<RealtimeStatusDto>(Operations.RealtimeConfigure, disabled.Settings with { Enabled = true }, CancellationToken.None);
        Assert.Equal(RealtimeState.Active, enabled.State);

        // Réactivée : la prochaine écriture du fichier déclenche l'analyse.
        await File.WriteAllBytesAsync(eicar, TestSamples.Eicar);
        await WaitUntilAsync(() => !File.Exists(eicar), "le fichier doit être isolé après réactivation");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        await using var db = agent.CreateDbContext();
        var settings = await db.AppSettings.ToListAsync();
        Assert.Contains(settings, s => s.Key == "realtime.enabled" && s.Value == "true");
        var audits = await db.AuditLogs.ToListAsync();
        Assert.Contains(audits, a => a.Operation == "configuration.set" && a.Target == "realtime.enabled" && a.Actor == TestAgentHost.Administrator.UserName);
        var logs = await db.ActivityLogs.ToListAsync();
        Assert.Contains(logs, l => l.EventType == "RealtimeStateChanged" && l.Message.Contains("désactivée", StringComparison.Ordinal));
        Assert.Contains(logs, l => l.EventType == "RealtimeStateChanged" && l.Message.Contains("activée", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Settings_survive_a_service_restart()
    {
        var dataRoot = Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        var watched = TestSamples.CreateTempDirectory();
        var extra = TestSamples.CreateTempDirectory();
        await using (var agent = await TestAgentHost.StartAsync(dataRoot, TestAgentHost.Administrator, realtimeRoots: [watched]))
        await using (var client = await agent.ConnectAsync())
        {
            var status = await client.SendAsync<RealtimeStatusDto>(Operations.RealtimeConfigure, new RealtimeSettingsDto(Enabled: true, AutoQuarantine: false, TerminateProcesses: false, ScanAllFiles: true, ExtraPaths: [extra]), CancellationToken.None);
            Assert.Equal(2, status.WatchedPaths.Count);
            Assert.Contains(status.WatchedPaths, p => p.Path == extra && !p.IsDefault && p.IsActive);
        }

        await using (var agent = await TestAgentHost.StartAsync(dataRoot, TestAgentHost.Administrator, realtimeRoots: [watched]))
        await using (var client = await agent.ConnectAsync())
        {
            var status = await StatusAsync(client);
            Assert.False(status.Settings.AutoQuarantine);
            Assert.False(status.Settings.TerminateProcesses);
            Assert.True(status.Settings.ScanAllFiles);
            Assert.Equal([extra], status.Settings.ExtraPaths);

            // Quarantaine automatique désactivée : la menace est signalée mais le fichier reste en place.
            var eicar = Path.Combine(extra, "eicar.txt");
            await File.WriteAllBytesAsync(eicar, TestSamples.Eicar);
            await WaitUntilAsync(() => agent.Get<RealtimeProtectionService>().GetStatusAsync(CancellationToken.None).Result.ThreatsBlocked == 1, "détection dans le dossier supplémentaire (mode tous les fichiers)");
            Assert.True(File.Exists(eicar));
            var threats = await client.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(), CancellationToken.None);
            Assert.Contains(threats.Items, t => t.Source == "Realtime" && t.ActionTaken == "None");
        }
    }

    [Fact]
    public async Task Invalid_configuration_is_rejected()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator, realtimeRoots: [TestSamples.CreateTempDirectory()]);
        await using var client = await agent.ConnectAsync();
        foreach (var bad in new[] { "relatif/dossier", "C:\\..\\Windows", "\\\\serveur\\partage" })
        {
            var response = await client.SendRawAsync(Operations.RealtimeConfigure, new RealtimeSettingsDto(ExtraPaths: [bad]), CancellationToken.None);
            Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);
        }
    }

    [Fact]
    public async Task Missing_folder_is_reported_not_presented_as_watched()
    {
        var watched = TestSamples.CreateTempDirectory();
        var missing = Path.Combine(TestSamples.CreateTempDirectory(), "absent");
        await using var agent = await TestAgentHost.StartAsync(realtimeRoots: [watched, missing]);
        await using var client = await agent.ConnectAsync();

        var status = await StatusAsync(client);
        Assert.Equal(RealtimeState.Degraded, status.State);
        var absent = Assert.Single(status.WatchedPaths, p => p.Path == missing);
        Assert.False(absent.IsActive);
        Assert.NotNull(absent.Error);

        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(ModuleStatus.Degraded, health.Modules.Single(m => m.ModuleId == RealtimeProtectionService.Id).Status);
    }

    [Fact]
    public async Task File_restored_by_administrator_is_not_quarantined_again()
    {
        var watched = TestSamples.CreateTempDirectory();
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator, realtimeRoots: [watched]);
        await using var client = await agent.ConnectAsync();

        var eicar = Path.Combine(watched, "eicar.com");
        await File.WriteAllBytesAsync(eicar, TestSamples.Eicar);
        await WaitUntilAsync(() => !File.Exists(eicar), "isolement initial");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);

        var item = Assert.Single(await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));
        var restored = await client.SendAsync<QuarantineOperationResult>(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);
        Assert.True(restored.Succeeded);

        await Task.Delay(1500);
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);
        Assert.True(File.Exists(restored.RestoredPath));
        var quarantine = await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None);
        Assert.DoesNotContain(quarantine, q => q.Status == QuarantineStatus.Isolated);
    }

    [Fact]
    public async Task Excluded_folder_is_never_analysed()
    {
        var watched = TestSamples.CreateTempDirectory();
        var excluded = Path.Combine(watched, "exclu");
        Directory.CreateDirectory(excluded);
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator, realtimeRoots: [watched]);
        await using (var db = agent.CreateDbContext())
        {
            db.Exclusions.Add(new Exclusion { Kind = ExclusionKind.Path, Scope = ExclusionScope.Realtime, Value = excluded, IsEnabled = true, CreatedAt = DateTime.UtcNow, CreatedBy = "test" });
            await db.SaveChangesAsync();
        }

        // Les exclusions sont relues à chaque reconfiguration (et périodiquement).
        await using var client = await agent.ConnectAsync();
        var status = await StatusAsync(client);
        await client.SendAsync<RealtimeStatusDto>(Operations.RealtimeConfigure, status.Settings, CancellationToken.None);

        var ignored = Path.Combine(excluded, "eicar.com");
        var detected = Path.Combine(watched, "eicar.com");
        await File.WriteAllBytesAsync(ignored, TestSamples.Eicar);
        await File.WriteAllBytesAsync(detected, TestSamples.Eicar);
        await WaitUntilAsync(() => !File.Exists(detected), "le fichier hors exclusion est isolé");
        await agent.Get<RealtimeProtectionService>().WaitForIdleAsync(Timeout);
        Assert.True(File.Exists(ignored));
    }
}
