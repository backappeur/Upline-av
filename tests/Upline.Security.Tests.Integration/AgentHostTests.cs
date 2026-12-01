using Upline.Security.Contracts.Licensing;
using Microsoft.EntityFrameworkCore;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>Démarre l'agent complet (sans interface) et dialogue avec lui par le Named Pipe réel.</summary>
public class AgentHostTests
{
    [Fact]
    public async Task Agent_starts_without_ui_creates_database_and_directories()
    {
        await using var agent = await TestAgentHost.StartAsync();

        Assert.True(File.Exists(Path.Combine(agent.DataRoot, "Data", "upline-security.db")));
        foreach (var dir in new[] { "Config", "Quarantine", "Signatures", "Updates", "Logs" })
        {
            Assert.True(Directory.Exists(Path.Combine(agent.DataRoot, dir)), dir);
        }

        await using var db = agent.CreateDbContext();
        Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == NotificationTypes.AgentStarted);
        Assert.NotEmpty(await db.EngineStates.ToListAsync());
    }

    [Fact]
    public async Task Health_get_returns_real_state_over_named_pipe()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();

        var report = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);

        Assert.Equal(PipeProtocol.CurrentVersion, report.ProtocolVersion);
        Assert.Equal(ProtectionLevel.NotAvailable, report.ProtectionLevel);
        Assert.True(report.Database.IsAvailable);
        Assert.Equal(0, report.Database.PendingMigrations);
        Assert.NotNull(report.SignaturesVersion);
        Assert.NotNull(report.DetectionContent);
        Assert.True(report.DetectionContent!.SignatureCount > 0);
        Assert.Null(report.ActiveScan);
        Assert.Null(report.LastScan);
        Assert.Equal(0, report.ThreatsDetectedTotal);
        Assert.Contains(report.RecentActivity, a => a.EventType == NotificationTypes.AgentStarted);

        var byId = report.Modules.ToDictionary(m => m.ModuleId);
        Assert.Equal(ModuleStatus.Healthy, byId["agent.core"].Status);
        Assert.Equal(ModuleStatus.Healthy, byId["data.sqlite"].Status);
        Assert.Equal(ModuleStatus.Healthy, byId["agent.communication"].Status);

        // V2.0 : moteurs et scanner à la demande réellement opérationnels.
        foreach (var id in new[] { "detection.core", "detection.sha256", "detection.signatures", "detection.heuristics", "detection.scoring", "scanner.core", "scanner.filesystem", "protection.quarantine", "updates.core", "updates.verification", "licensing.core" })
        {
            Assert.True(byId[id].Status == ModuleStatus.Healthy, $"{id} : {byId[id].Message}");
            Assert.Null(byId[id].PlannedRelease);
        }

        // Sans licence : édition FREE, la planification (HOME et plus) n'est pas démarrée et le dit.
        Assert.Equal("FREE", report.Edition);
        Assert.NotNull(report.License);
        Assert.Equal(LicenseState.Unlicensed, report.License!.State);
        Assert.True(report.License.TrialAvailable);
        Assert.Equal(ModuleStatus.NotLicensed, byId["scanner.scheduler"].Status);
        Assert.Contains("HOME", byId["scanner.scheduler"].Message, StringComparison.Ordinal);

        // YARA : opérationnel seulement là où libyara est livrée (Windows x64), sinon indisponible et dit comme tel.
        Assert.Equal(OperatingSystem.IsWindows() ? ModuleStatus.Healthy : ModuleStatus.Unavailable, byId["detection.yara"].Status);

        // Aucune protection permanente n'est présentée comme opérationnelle avant sa version.
        foreach (var id in new[] { "protection.realtime", "protection.ransomware", "protection.removable", "platform.amsi" })
        {
            Assert.Equal(ModuleStatus.Unavailable, byId[id].Status);
            Assert.NotNull(byId[id].PlannedRelease);
        }
    }

    [Fact]
    public async Task Protection_get_reports_every_component_disabled()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();

        var state = await client.SendAsync<ProtectionState>(Operations.ProtectionGet, null, CancellationToken.None);
        Assert.Equal(ProtectionLevel.NotAvailable, state.Level);
        Assert.Equal(4, state.Components.Count);
        Assert.All(state.Components, c => Assert.False(c.IsEnabled));
    }

    [Fact]
    public async Task Logs_query_filters_and_paginates()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();

        var all = await client.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, new LogsQueryRequest(PageSize: 10), CancellationToken.None);
        Assert.True(all.TotalCount >= 1);

        var service = await client.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, new LogsQueryRequest(Category: LogCategory.Service, Search: "démarré"), CancellationToken.None);
        Assert.Contains(service.Items, i => i.EventType == NotificationTypes.AgentStarted);

        var none = await client.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, new LogsQueryRequest(Search: "texte-introuvable-123"), CancellationToken.None);
        Assert.Equal(0, none.TotalCount);
    }

    [Fact]
    public async Task Threats_and_quarantine_lists_are_empty_real_data()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();

        var threats = await client.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(), CancellationToken.None);
        Assert.Equal(0, threats.TotalCount);
        var quarantine = await client.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, CancellationToken.None);
        Assert.Empty(quarantine);
    }

    [Fact]
    public async Task Unimplemented_features_report_not_available_instead_of_faking()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();

        var protection = await client.SendRawAsync(Operations.ProtectionUpdate, new ProtectionUpdateRequest(ProtectionComponent.RealtimeFileMonitoring, true), CancellationToken.None);
        Assert.Equal(ErrorCodes.FeatureNotAvailable, protection.ErrorCode);
    }

    [Fact]
    public async Task Scan_progress_for_unknown_scan_returns_not_found()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        var response = await client.SendRawAsync(Operations.ScanProgress, new ScanIdRequest(Guid.NewGuid()), CancellationToken.None);
        Assert.Equal(ErrorCodes.NotFound, response.ErrorCode);
    }

    [Fact]
    public async Task Invalid_scan_request_is_rejected_before_any_processing()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        var response = await client.SendRawAsync(Operations.ScanStart, new ScanRequest(ScanType.Custom, ["relative/path"]), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);
    }

    [Fact]
    public async Task Stopping_agent_notifies_connected_clients_and_logs_event()
    {
        var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        var stopped = new TaskCompletionSource<LocalNotification>();
        client.NotificationReceived += (_, n) =>
        {
            if (n.EventType == NotificationTypes.AgentStopped)
            {
                stopped.TrySetResult(n);
            }
        };

        // Garantit que la connexion est enregistrée côté service avant l'arrêt.
        await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);

        await agent.StopAsync();
        var notification = await stopped.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.NotNull(notification.PayloadJson);

        await using (var db = agent.CreateDbContext())
        {
            Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == NotificationTypes.AgentStopped);
        }

        await agent.DisposeAsync();
    }

    [Fact]
    public async Task Agent_restarts_on_existing_data_without_new_migration()
    {
        string dataRoot;
        await using (var first = await TestAgentHost.StartAsync())
        {
            dataRoot = first.DataRoot;
        }

        await using var second = await TestAgentHost.StartAsync(dataRoot);
        await using var client = await second.ConnectAsync();
        var report = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.True(report.Database.IsAvailable);
        Assert.True(report.RecentActivity.Count(a => a.EventType == NotificationTypes.AgentStarted) >= 2);
    }

    [Fact]
    public async Task Several_clients_can_be_connected_simultaneously()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var a = await agent.ConnectAsync();
        await using var b = await agent.ConnectAsync();
        var results = await Task.WhenAll(
            a.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None),
            b.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None));
        Assert.All(results, r => Assert.True(r.Database.IsAvailable));
    }
}
