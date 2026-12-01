using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Licensing;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>Licences de bout en bout : service réel, Named Pipe réel, clé d'émission de test.</summary>
public sealed class LicensingEndToEndTests : IDisposable
{
    private readonly TestLicenseIssuer _issuer = new();

    public void Dispose() => _issuer.Dispose();

    private Task<TestAgentHost> StartAsync(string? dataRoot = null) =>
        TestAgentHost.StartAsync(dataRoot, TestAgentHost.Administrator, configure: services =>
        {
            services.AddSingleton(_issuer.Ring);
            services.AddSingleton<IMachineIdentityProvider>(new FixedMachineIdentityProvider(TestLicenseIssuer.MachineId));

            // Poste de travail, quel que soit le système qui exécute les tests (le runner CI est un Windows Server).
            services.AddSingleton<Contracts.Platform.IPlatformInfoProvider>(new FixedPlatformInfoProvider(Contracts.Platform.WindowsProductType.Client));
        });

    private static async Task<ModuleStatus> SchedulerStatusAsync(Agent.Communication.Client.AgentPipeClient client)
    {
        var report = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        return report.Modules.Single(m => m.ModuleId == "scanner.scheduler").Status;
    }

    [Fact]
    public async Task Activation_starts_licensed_modules_and_removal_stops_them()
    {
        await using var agent = await StartAsync();
        await using var client = await agent.ConnectAsync();

        Assert.Equal(ModuleStatus.NotLicensed, await SchedulerStatusAsync(client));
        var denied = await client.SendRawAsync(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(Guid.NewGuid(), ScheduleFrequency.Daily, null, "03:00", true), CancellationToken.None);
        Assert.Equal(ErrorCodes.LicenseRequired, denied.ErrorCode);
        Assert.Contains("HOME", denied.Message, StringComparison.Ordinal);

        var activated = await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue(LicenseEdition.Business, expiresAt: DateTime.UtcNow.AddDays(200))), CancellationToken.None);
        Assert.True(activated.Succeeded, activated.Message);
        Assert.Equal(LicenseState.Active, activated.Status.State);
        Assert.Equal(ModuleStatus.Healthy, await SchedulerStatusAsync(client));

        var report = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal("BUSINESS", report.Edition);
        Assert.Equal("ACME Industries", report.License!.Customer);
        var schedule = Assert.Single(await client.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None));
        Assert.True((await client.SendRawAsync(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(schedule.Id, ScheduleFrequency.Daily, null, "03:00", true), CancellationToken.None)).Success);

        var removed = await client.SendAsync<LicenseActionResult>(Operations.LicenseDeactivate, null, CancellationToken.None);
        Assert.True(removed.Succeeded);
        Assert.Equal(ModuleStatus.NotLicensed, await SchedulerStatusAsync(client));

        // Chaque changement est journalisé.
        await using var db = agent.CreateDbContext();
        var entries = await db.ActivityLogs.Where(l => l.EventType == NotificationTypes.LicenseChanged).ToListAsync();
        Assert.True(entries.Count >= 2);
        Assert.Contains(entries, e => e.Message.Contains("BUSINESS", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Forged_or_foreign_keys_are_refused_and_audited()
    {
        await using var agent = await StartAsync();
        await using var client = await agent.ConnectAsync();

        using var stranger = new TestLicenseIssuer();
        var forged = await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(stranger.Issue(LicenseEdition.Enterprise)), CancellationToken.None);
        Assert.False(forged.Succeeded);
        Assert.Equal(LicenseProblem.InvalidSignature, forged.Problem);

        var otherMachine = await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue(LicenseEdition.Home, machineId: "AAAA-BBBB-CCCC-DDDD-EEEE")), CancellationToken.None);
        Assert.Equal(LicenseProblem.WrongMachine, otherMachine.Problem);
        Assert.Equal(LicenseState.Unlicensed, otherMachine.Status.State);

        var empty = await client.SendRawAsync(Operations.LicenseActivate, new LicenseActivateRequest("  "), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, empty.ErrorCode);

        await using var db = agent.CreateDbContext();
        Assert.Contains(await db.AuditLogs.ToListAsync(), a => a.Operation == Operations.LicenseActivate);
    }

    [Fact]
    public async Task Standard_user_can_read_but_not_change_the_license()
    {
        await using var agent = await StartAsync();
        agent.Identity!.Identity = TestAgentHost.StandardUser;
        await using var client = await agent.ConnectAsync();

        var status = await client.SendAsync<LicenseStatusDto>(Operations.LicenseGet, null, CancellationToken.None);
        Assert.Equal(TestLicenseIssuer.MachineId, status.MachineId);
        Assert.True(status.TrialAvailable);

        foreach (var (op, payload) in new (string, object?)[]
                 {
                     (Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue())),
                     (Operations.LicenseTrial, null),
                     (Operations.LicenseDeactivate, null),
                 })
        {
            Assert.Equal(ErrorCodes.AccessDenied, (await client.SendRawAsync(op, payload, CancellationToken.None)).ErrorCode);
        }
    }

    [Fact]
    public async Task License_and_trial_survive_a_service_restart()
    {
        var root = Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        await using (var agent = await StartAsync(root))
        {
            await using var client = await agent.ConnectAsync();
            Assert.True((await client.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None)).Succeeded);
            Assert.False((await client.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None)).Succeeded);
            Assert.True((await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue(LicenseEdition.Home, expiresAt: DateTime.UtcNow.AddDays(10))), CancellationToken.None)).Succeeded);
        }

        await using (var agent = await StartAsync(root))
        {
            await using var client = await agent.ConnectAsync();
            var status = await client.SendAsync<LicenseStatusDto>(Operations.LicenseGet, null, CancellationToken.None);
            Assert.Equal(LicenseState.ExpiringSoon, status.State);
            Assert.Equal(LicenseEdition.Home, status.EffectiveEdition);
            Assert.False(status.TrialAvailable);
            Assert.Equal(ModuleStatus.Healthy, await SchedulerStatusAsync(client));
        }
    }

    [Fact]
    public async Task On_windows_server_only_server_editions_apply_and_the_trial_is_server()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator, configure: services =>
        {
            services.AddSingleton(_issuer.Ring);
            services.AddSingleton<IMachineIdentityProvider>(new FixedMachineIdentityProvider(TestLicenseIssuer.MachineId));
            services.AddSingleton<Contracts.Platform.IPlatformInfoProvider>(new FixedPlatformInfoProvider(Contracts.Platform.WindowsProductType.Server));
        });
        await using var client = await agent.ConnectAsync();

        var business = await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue(LicenseEdition.Business)), CancellationToken.None);
        Assert.Equal(LicenseProblem.EditionNotAllowedOnServer, business.Problem);

        var trial = await client.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None);
        Assert.Equal(LicenseEdition.Server, trial.Status.EffectiveEdition);

        var server = await client.SendAsync<LicenseActionResult>(Operations.LicenseActivate, new LicenseActivateRequest(_issuer.Issue(LicenseEdition.Server)), CancellationToken.None);
        Assert.True(server.Succeeded, server.Message);
    }

    [Fact]
    public async Task License_change_is_notified_to_connected_clients()
    {
        await using var agent = await StartAsync();
        await using var client = await agent.ConnectAsync();
        var received = new TaskCompletionSource<LocalNotification>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.NotificationReceived += (_, n) =>
        {
            if (n.EventType == NotificationTypes.LicenseChanged)
            {
                received.TrySetResult(n);
            }
        };
        await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);

        await client.SendAsync<LicenseActionResult>(Operations.LicenseTrial, null, CancellationToken.None);
        var notification = await received.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var payload = PipeProtocol.Deserialize<LicenseChangedEvent>(notification.PayloadJson!);
        Assert.Equal(LicenseState.Trial, payload!.State);
        Assert.Equal(LicenseEdition.Business, payload.EffectiveEdition);
    }
}
