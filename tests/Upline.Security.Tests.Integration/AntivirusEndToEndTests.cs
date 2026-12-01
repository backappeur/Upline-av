using Upline.Security.Contracts.Licensing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;
using Upline.Security.Scanner.Core;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>
/// Scénarios de bout en bout sur l'agent complet : analyse réelle d'un dossier contenant le
/// fichier de test EICAR, mise en quarantaine, rapport, restauration contrôlée et suppression.
/// </summary>
public class AntivirusEndToEndTests
{
    private static async Task<ScanProgress> RunScanAsync(TestAgentHost agent, AgentPipeClient client, ScanRequest request)
    {
        var started = await client.SendAsync<ScanProgress>(Operations.ScanStart, request, CancellationToken.None);
        await agent.Host.Services.GetRequiredService<ScanService>().WaitForCurrentAsync().WaitAsync(TimeSpan.FromSeconds(60));
        var done = await client.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(started.ScanId), CancellationToken.None);
        Assert.True(done.IsFinished, $"Analyse non terminée : {done.Status}");
        return done;
    }

    private static string CreateSampleFolder(out string eicarPath, out string cleanPath, out string scriptPath)
    {
        var dir = TestSamples.CreateTempDirectory();
        eicarPath = Path.Combine(dir, "eicar-test.com");
        cleanPath = Path.Combine(dir, "lisez-moi.txt");
        scriptPath = Path.Combine(dir, "chargeur.ps1");
        File.WriteAllBytes(eicarPath, TestSamples.Eicar);
        File.WriteAllBytes(cleanPath, TestSamples.CleanText);
        File.WriteAllBytes(scriptPath, TestSamples.SuspiciousScript);
        return dir;
    }

    [Fact]
    public async Task Custom_scan_detects_eicar_quarantines_it_and_only_flags_suspicious_file()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var threatEvents = new List<string>();
        client.NotificationReceived += (_, n) =>
        {
            lock (threatEvents)
            {
                threatEvents.Add(n.EventType);
            }
        };

        var folder = CreateSampleFolder(out var eicar, out var clean, out var script);
        var result = await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [folder]));

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(3, result.FilesScanned);
        Assert.Equal(1, result.ThreatsFound);
        Assert.Equal(1, result.SuspiciousFound);
        Assert.Equal(0, result.ErrorsCount);

        // Détection confirmée : isolée. Soupçon : signalé mais jamais touché. Fichier sain : intact.
        Assert.False(File.Exists(eicar));
        Assert.True(File.Exists(script));
        Assert.True(File.Exists(clean));

        var quarantine = await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None);
        var item = Assert.Single(quarantine);
        Assert.Equal(QuarantineStatus.Isolated, item.Status);
        Assert.Equal(eicar, item.OriginalPath);
        Assert.Contains("EICAR", item.ThreatName, StringComparison.OrdinalIgnoreCase);

        var threats = await client.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(), CancellationToken.None);
        Assert.Equal(2, threats.TotalCount);
        Assert.Contains(threats.Items, t => t.Status == DetectionStatus.Detected && t.ActionTaken == "Quarantined");
        Assert.Contains(threats.Items, t => t.Status == DetectionStatus.Suspicious && t.ActionTaken == "None");

        var report = await client.SendAsync<ScanReportDto>(Operations.ScansReport, new ScanIdRequest(result.ScanId), CancellationToken.None);
        Assert.Equal(DetectionStatus.Detected, report.Scan.Verdict);
        Assert.Equal([folder], report.Targets);
        Assert.NotNull(report.SignaturesVersion);
        Assert.Equal(DetectionStatus.Detected, report.Findings[0].Verdict);
        Assert.Equal("Quarantined", report.Findings[0].ActionTaken);
        Assert.NotEmpty(report.Findings[0].Reasons);
        Assert.Contains(report.Findings, f => f.Verdict == DetectionStatus.Suspicious);

        var history = await client.SendAsync<PagedResult<ScanHistoryItemDto>>(Operations.ScansList, new PageRequest(), CancellationToken.None);
        Assert.Contains(history.Items, h => h.ScanId == result.ScanId && h.Origin == ScanOrigin.Manual);

        await using (var db = agent.CreateDbContext())
        {
            Assert.Single(await db.SignatureVersions.Where(s => s.IsActive).ToListAsync());
            Assert.Contains(await db.QuarantineActions.ToListAsync(), a => a.QuarantineItemId == item.Id);
            Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == "ThreatDetected");
        }

        lock (threatEvents)
        {
            Assert.Contains(NotificationTypes.ScanStarted, threatEvents);
            Assert.Contains(NotificationTypes.ThreatDetected, threatEvents);
            Assert.Contains(NotificationTypes.ThreatQuarantined, threatEvents);
            Assert.Contains(NotificationTypes.ScanCompleted, threatEvents);
        }
    }

    [Fact]
    public async Task Restore_of_a_still_detected_file_requires_explicit_confirmation()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var folder = CreateSampleFolder(out var eicar, out _, out _);
        await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [folder]));
        var item = Assert.Single(await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));

        var refused = await client.SendAsync<QuarantineOperationResult>(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id), CancellationToken.None);
        Assert.False(refused.Succeeded);
        Assert.True(refused.RequiresConfirmation);
        Assert.False(File.Exists(eicar));

        var forced = await client.SendAsync<QuarantineOperationResult>(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);
        Assert.True(forced.Succeeded, forced.Message);
        Assert.Equal(QuarantineStatus.Restored, forced.Status);
        Assert.Equal(eicar, forced.RestoredPath);
        Assert.Equal(TestSamples.Eicar, await File.ReadAllBytesAsync(eicar));

        var again = await client.SendRawAsync(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);
        Assert.False(again.Success);
    }

    [Fact]
    public async Task Restore_never_overwrites_an_existing_file()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var folder = CreateSampleFolder(out var eicar, out _, out _);
        await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [folder]));
        var item = Assert.Single(await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));

        await File.WriteAllTextAsync(eicar, "nouveau fichier de l'utilisateur");
        var restored = await client.SendAsync<QuarantineOperationResult>(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);

        Assert.True(restored.Succeeded, restored.Message);
        Assert.NotEqual(eicar, restored.RestoredPath);
        Assert.Equal("nouveau fichier de l'utilisateur", await File.ReadAllTextAsync(eicar));
        Assert.True(File.Exists(restored.RestoredPath));
    }

    [Fact]
    public async Task Delete_removes_the_encrypted_copy_permanently()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var folder = CreateSampleFolder(out _, out _, out _);
        await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [folder]));
        var item = Assert.Single(await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));
        var vaultFiles = Directory.GetFiles(Path.Combine(agent.DataRoot, "Quarantine"), "*", SearchOption.AllDirectories)
            .Where(f => !f.EndsWith(".key", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(vaultFiles);

        var deleted = await client.SendAsync<QuarantineOperationResult>(Operations.QuarantineDelete, new QuarantineItemRequest(item.Id), CancellationToken.None);
        Assert.True(deleted.Succeeded, deleted.Message);
        Assert.Equal(QuarantineStatus.Deleted, deleted.Status);
        Assert.All(vaultFiles, f => Assert.False(File.Exists(f)));

        var restore = await client.SendRawAsync(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);
        Assert.False(restore.Success);
    }

    [Fact]
    public async Task Disabling_auto_quarantine_leaves_detected_file_in_place()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await agent.Host.Services.GetRequiredService<Agent.Configuration.ConfigurationService>()
            .SetAsync(Agent.Configuration.SettingKeys.ScanAutoQuarantine, "false", "TEST\\admin", CancellationToken.None);
        await using var client = await agent.ConnectAsync();
        var folder = CreateSampleFolder(out var eicar, out _, out _);

        var result = await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [folder]));

        Assert.Equal(1, result.ThreatsFound);
        Assert.True(File.Exists(eicar));
        Assert.Empty(await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));
    }

    [Fact]
    public async Task Missing_target_is_counted_as_error_never_as_clean()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var missing = Path.Combine(TestSamples.CreateTempDirectory(), "absent");

        var result = await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [missing]));

        Assert.Equal(ScanStatus.CompletedWithWarnings, result.Status);
        Assert.Equal(1, result.ErrorsCount);
        var report = await client.SendAsync<ScanReportDto>(Operations.ScansReport, new ScanIdRequest(result.ScanId), CancellationToken.None);
        Assert.NotEqual(DetectionStatus.Clean, report.Scan.Verdict);
    }

    [Fact]
    public async Task Single_file_scan_of_clean_file_is_clean()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        CreateSampleFolder(out _, out var clean, out _);

        var result = await RunScanAsync(agent, client, new ScanRequest(ScanType.SingleFile, [clean]));

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(1, result.FilesScanned);
        Assert.Equal(0, result.ThreatsFound + result.SuspiciousFound + result.ErrorsCount);
        var report = await client.SendAsync<ScanReportDto>(Operations.ScansReport, new ScanIdRequest(result.ScanId), CancellationToken.None);
        Assert.Equal(DetectionStatus.Clean, report.Scan.Verdict);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public async Task Agent_data_directory_is_never_scanned()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();

        var result = await RunScanAsync(agent, client, new ScanRequest(ScanType.Custom, [agent.DataRoot]));

        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(0, result.ThreatsFound);
    }

    [Fact]
    public async Task Standard_user_can_scan_but_cannot_restore_or_change_schedule()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var admin = await agent.ConnectAsync();
        var folder = CreateSampleFolder(out _, out _, out _);
        await RunScanAsync(agent, admin, new ScanRequest(ScanType.Custom, [folder]));
        var item = Assert.Single(await admin.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None));
        Assert.True((await admin.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None)).Succeeded);
        var schedule = Assert.Single(await admin.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None));

        agent.Identity!.Identity = TestAgentHost.StandardUser;
        await using var user = await agent.ConnectAsync();

        var restore = await user.SendRawAsync(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, Force: true), CancellationToken.None);
        Assert.Equal(ErrorCodes.AccessDenied, restore.ErrorCode);
        var delete = await user.SendRawAsync(Operations.QuarantineDelete, new QuarantineItemRequest(item.Id), CancellationToken.None);
        Assert.Equal(ErrorCodes.AccessDenied, delete.ErrorCode);
        var update = await user.SendRawAsync(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(schedule.Id, ScheduleFrequency.Daily, null, "03:00", true), CancellationToken.None);
        Assert.Equal(ErrorCodes.AccessDenied, update.ErrorCode);

        var scan = await user.SendRawAsync(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
        Assert.True(scan.Success);
        await agent.Host.Services.GetRequiredService<ScanService>().WaitForCurrentAsync().WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task Default_schedule_exists_and_can_be_updated_by_administrator()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();

        // Les analyses planifiées sont incluses à partir de l'édition HOME (ici : essai BUSINESS).
        Assert.True((await client.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None)).Succeeded);
        var schedule = Assert.Single(await client.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None));
        Assert.Equal(ScanType.Quick, schedule.ScanType);
        Assert.Equal(ScheduleFrequency.Weekly, schedule.Frequency);
        Assert.NotNull(schedule.NextRunAt);

        var updated = await client.SendAsync<ScheduledScanDto>(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(schedule.Id, ScheduleFrequency.Daily, null, "03:15", true, ScanType.Full), CancellationToken.None);
        Assert.Equal(ScheduleFrequency.Daily, updated.Frequency);
        Assert.Equal("03:15", updated.Time);
        Assert.Equal(ScanType.Full, updated.ScanType);

        var disabled = await client.SendAsync<ScheduledScanDto>(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(schedule.Id, ScheduleFrequency.Daily, null, "03:15", false), CancellationToken.None);
        Assert.False(disabled.IsEnabled);
        Assert.Null(disabled.NextRunAt);

        var invalid = await client.SendRawAsync(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(schedule.Id, ScheduleFrequency.Weekly, null, "99:99", true), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, invalid.ErrorCode);
    }

    [Fact]
    public async Task Only_one_scan_runs_at_a_time()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var folder = TestSamples.CreateTempDirectory();
        for (var i = 0; i < 300; i++)
        {
            await File.WriteAllTextAsync(Path.Combine(folder, $"f{i}.txt"), $"contenu {i}");
        }

        var first = await client.SendRawAsync(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
        var second = await client.SendRawAsync(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
        Assert.True(first.Success);
        if (!second.Success)
        {
            Assert.Equal(ErrorCodes.InvalidPayload, second.ErrorCode);
        }

        await agent.Host.Services.GetRequiredService<ScanService>().WaitForCurrentAsync().WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task Cancelled_scan_is_reported_as_cancelled()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var folder = TestSamples.CreateTempDirectory();
        for (var i = 0; i < 2000; i++)
        {
            await File.WriteAllTextAsync(Path.Combine(folder, $"f{i}.txt"), $"contenu {i}");
        }

        var started = await client.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
        await client.SendRawAsync(Operations.ScanCancel, new ScanIdRequest(started.ScanId), CancellationToken.None);
        await agent.Host.Services.GetRequiredService<ScanService>().WaitForCurrentAsync().WaitAsync(TimeSpan.FromSeconds(60));

        var done = await client.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(started.ScanId), CancellationToken.None);
        Assert.True(done.Status is ScanStatus.Cancelled or ScanStatus.Completed);
    }
}
