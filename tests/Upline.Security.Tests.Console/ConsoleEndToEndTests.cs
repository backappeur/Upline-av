using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Agent.Management;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Console.Server.Services;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Console;

/// <summary>
/// Agent UPLINE SECURITY complet (mêmes enregistrements que le service) raccordé à une console
/// réelle par HTTP : inscription, rapports, politiques, commandes, révocation.
/// </summary>
public class ConsoleEndToEndTests
{
    private static async Task<TestAgentHost> StartManagedAgentAsync(ConsoleTestServer console, string token, string name, Upline.Security.Agent.Communication.Server.ClientIdentity? identity = null) =>
        await TestAgentHost.StartAsync(
            identity: identity ?? TestAgentHost.Administrator,
            configureOptions: o =>
            {
                o.Management.ServerUrl = console.BaseAddress.ToString();
                o.Management.EnrollmentToken = token;
                o.Management.DeviceName = name;
            });

    private static void Poke(TestAgentHost agent) => agent.Host.Services.GetRequiredService<ManagementWorker>().ExchangeNow();

    private static async Task<string> CreateTokenAsync(AdminClient admin, int maxUses = 5) =>
        (await admin.PostAsync<CreatedEnrollmentTokenDto>("/enrollment-tokens", new CreateEnrollmentTokenRequest("Tests", null, 1, maxUses))).Token;

    private static async Task<DeviceDetailDto> WaitForDeviceAsync(AdminClient admin, TestAgentHost agent, Func<DeviceDetailDto, bool> done)
    {
        var devices = await Wait.UntilAsync(() => admin.GetAsync<List<DeviceRowDto>>("/devices"), d => d.Count > 0, poke: () => Poke(agent));
        return await Wait.UntilAsync(() => admin.GetAsync<DeviceDetailDto>("/devices/" + devices[0].Id), done, poke: () => Poke(agent));
    }

    [Fact]
    public async Task Agent_enrolls_reports_real_state_and_applies_policy()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var admin = await console.LoginAdminAsync();
        var token = await CreateTokenAsync(admin);

        await using var agent = await StartManagedAgentAsync(console, token, "PC-COMPTA-01");
        var detail = await WaitForDeviceAsync(admin, agent, d => d.Report is not null);

        Assert.Equal("PC-COMPTA-01", detail.Device.MachineName);
        Assert.NotNull(detail.Device.SignaturesVersion);
        Assert.Equal(detail.Report!.DetectionContent!.SignaturesVersion, detail.Device.SignaturesVersion);
        Assert.Contains(ManagementCommands.QuickScan, detail.Report.SupportedCommands);
        Assert.Contains(PolicySettings.ScheduledScan, detail.Report.SupportedPolicySettings);
        Assert.NotEqual(DeviceHealth.Offline, detail.Device.Health);
        Assert.Contains(detail.Report.Modules, m => m.ModuleId == "detection.signatures");

        // Le secret n'est jamais conservé en clair par la console.
        await using (var db = console.App.Services.GetRequiredService<Microsoft.EntityFrameworkCore.IDbContextFactory<ConsoleDbContext>>().CreateDbContext())
        {
            var device = db.Devices.Single();
            Assert.Equal(64, device.SecretHash.Length);
        }

        // Politique : planification hebdomadaire imposée au groupe par défaut.
        var policy = await admin.PostAsync<PolicyDto>("/policies", new SavePolicyRequest(
            "Standard", null,
            new ScheduledScanPolicy(Contracts.Ipc.Payloads.ScheduleFrequency.Weekly, DayOfWeek.Thursday, "13:45", true, ScanType.Quick),
            new UpdatePolicy(false, 6, null)));
        var groups = await admin.GetAsync<List<GroupDto>>("/groups");
        var group = groups.Single(g => g.IsDefault);
        await admin.PutAsync<GroupDto>("/groups/" + group.Id, new SaveGroupRequest(group.Name, null, policy.Id));

        detail = await Wait.UntilAsync(() => admin.GetAsync<DeviceDetailDto>("/devices/" + detail.Device.Id), d => d.Device.AppliedPolicyRevision == policy.Revision, poke: () => Poke(agent));
        Assert.All(detail.Report!.Policy!.Directives, d => Assert.Equal(PolicyDirectiveOutcome.Applied, d.Outcome));

        // Le réglage est réellement appliqué sur le poste (vu par le canal local).
        await using var client = await agent.ConnectAsync();
        var schedules = await client.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None);
        Assert.Equal("13:45", schedules[0].Time);
        Assert.Equal(DayOfWeek.Thursday, schedules[0].Day);
        var status = await client.SendAsync<ManagementStatusDto>(Operations.ManagementGet, null, CancellationToken.None);
        Assert.Equal(ManagementConnectionState.Connected, status.State);
        Assert.Equal("Console de test", status.ConsoleName);
        Assert.Equal("Standard", status.PolicyName);

        var policies = await admin.GetAsync<List<PolicyDto>>("/policies");
        Assert.Equal(1, policies.Single().DevicesCompliant);
    }

    [Fact]
    public async Task Console_sees_threat_and_deletes_quarantined_file_by_command()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var admin = await console.LoginAdminAsync();
        var token = await CreateTokenAsync(admin);
        await using var agent = await StartManagedAgentAsync(console, token, "PC-RH-02");

        var folder = TestSamples.CreateTempDirectory();
        await File.WriteAllBytesAsync(Path.Combine(folder, "eicar.com"), TestSamples.Eicar);
        await using (var client = await agent.ConnectAsync())
        {
            var scan = await client.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
            await Wait.UntilAsync(() => client.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(scan.ScanId), CancellationToken.None), p => p.IsFinished);
        }

        var detail = await WaitForDeviceAsync(admin, agent, d => d.Report?.QuarantineCount == 1 && d.Threats.Count == 1);
        Assert.Equal("Quarantined", detail.Threats[0].ActionTaken);
        Assert.False(detail.Threats[0].IsActive);
        var item = detail.Report!.Quarantine.Single();

        var commands = await admin.PostAsync<List<CommandDto>>("/commands", new CreateCommandRequest([detail.Device.Id], ManagementCommands.QuarantineDelete, item.Id, item.OriginalPath));
        var done = await Wait.UntilAsync(() => admin.GetAsync<List<CommandDto>>("/commands?deviceId=" + detail.Device.Id), c => c[0].Status is ManagementCommandStatus.Succeeded or ManagementCommandStatus.Failed, poke: () => Poke(agent));
        Assert.Equal(ManagementCommandStatus.Succeeded, done[0].Status);
        Assert.Equal(commands[0].Id, done[0].Id);

        detail = await Wait.UntilAsync(() => admin.GetAsync<DeviceDetailDto>("/devices/" + detail.Device.Id), d => d.Report!.QuarantineCount == 0, poke: () => Poke(agent));

        // L'action de la console figure dans l'audit local du poste, au nom de la console.
        await using var db = agent.CreateDbContext();
        Assert.Contains(db.AuditLogs.ToList(), a => a.Operation == Operations.QuarantineDelete && a.Actor.StartsWith("console:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Revoked_device_is_refused_and_agent_reports_rejection()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var admin = await console.LoginAdminAsync();
        var token = await CreateTokenAsync(admin);
        await using var agent = await StartManagedAgentAsync(console, token, "PC-SORTANT");
        var detail = await WaitForDeviceAsync(admin, agent, d => d.Report is not null);

        await admin.PostAsync("/devices/" + detail.Device.Id + "/revoke", null);
        var state = agent.Host.Services.GetRequiredService<ManagementState>();
        await Wait.UntilAsync(() => Task.FromResult(state.Current.State), s => s == ManagementConnectionState.Rejected, poke: () => Poke(agent));

        var created = await admin.PostRawAsync("/commands", new CreateCommandRequest([detail.Device.Id], ManagementCommands.QuickScan));
        Assert.Equal(HttpStatusCode.BadRequest, created.StatusCode);
    }

    [Fact]
    public async Task Enrollment_requires_a_valid_token_and_counts_uses()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var admin = await console.LoginAdminAsync();
        var token = await CreateTokenAsync(admin, maxUses: 1);
        using var http = new HttpClient { BaseAddress = console.BaseAddress };

        EnrollRequest Request(string t) => new(ManagementProtocol.CurrentVersion, t, Guid.NewGuid(), "PC", "2.1.0", null);
        var bad = await http.PostAsJsonAsync(ManagementProtocol.EnrollPath, Request("UPL-faux"), ManagementJson.Options);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var ok = await http.PostAsJsonAsync(ManagementProtocol.EnrollPath, Request(token), ManagementJson.Options);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var enrolled = (await ok.Content.ReadFromJsonAsync<EnrollResponse>(ManagementJson.Options))!;
        Assert.True(enrolled.DeviceSecret.Length >= 43);

        var exhausted = await http.PostAsJsonAsync(ManagementProtocol.EnrollPath, Request(token), ManagementJson.Options);
        Assert.Equal(HttpStatusCode.BadRequest, exhausted.StatusCode);

        // Rapport avec un secret erroné : refusé.
        using var report = new HttpRequestMessage(HttpMethod.Post, ManagementProtocol.ReportPath) { Content = JsonContent.Create(new { }) };
        report.Headers.Add(ManagementProtocol.DeviceIdHeader, enrolled.DeviceId.ToString());
        report.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", "mauvais-secret");
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(report)).StatusCode);

        var tokens = await admin.GetAsync<List<EnrollmentTokenDto>>("/enrollment-tokens");
        Assert.Equal(1, tokens.Single().Uses);
        Assert.False(tokens.Single().IsUsable);
    }

    [Fact]
    public async Task Admin_api_enforces_session_csrf_roles_and_lockout()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var anonymous = new AdminClient(console.BaseAddress);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostRawAsync("/commands", new { })).StatusCode);

        using var admin = await console.LoginAdminAsync();

        // Sans l'en-tête anti-CSRF, une requête de modification est rejetée même avec une session valide.
        using (var noCsrf = new AdminClient(console.BaseAddress, csrfHeader: false))
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await noCsrf.PostRawAsync("/auth/login", new LoginRequest("admin", ConsoleTestServer.AdminPassword))).StatusCode);
        }

        // Mot de passe trop faible refusé ; compte en lecture seule.
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostRawAsync("/users", new CreateUserRequest("lecteur", "court", ConsoleRole.Viewer))).StatusCode);
        await admin.PostAsync("/users", new CreateUserRequest("lecteur", "Lecture-Seule-2026", ConsoleRole.Viewer));
        using var viewer = new AdminClient(console.BaseAddress);
        Assert.Equal(HttpStatusCode.OK, (await viewer.LoginAsync("lecteur", "Lecture-Seule-2026")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await viewer.PostRawAsync("/auth/password", new ChangePasswordRequest("Lecture-Seule-2026", "Lecture-Seule-2027"))).StatusCode);
        await viewer.GetAsync<OverviewDto>("/overview");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostRawAsync("/policies", new SavePolicyRequest("X", null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostRawAsync("/enrollment-tokens", new CreateEnrollmentTokenRequest("X", null, 1, 1))).StatusCode);

        // Commande hors liste blanche refusée.
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostRawAsync("/commands", new CreateCommandRequest([Guid.NewGuid()], "system.exec"))).StatusCode);

        // Verrouillage après 5 échecs, même avec le bon mot de passe ensuite.
        using var attacker = new AdminClient(console.BaseAddress);
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await attacker.LoginAsync("lecteur", "mauvais-mot-de-passe")).StatusCode);
        }

        Assert.Equal(HttpStatusCode.Locked, (await attacker.LoginAsync("lecteur", "Lecture-Seule-2027")).StatusCode);

        var audit = await admin.GetAsync<PageDto<AuditDto>>("/audit");
        Assert.Contains(audit.Items, a => a.Action == "auth.login" && !a.Success);
        Assert.Contains(audit.Items, a => a.Action == "user.create" && a.Target == "lecteur");
    }

    [Fact]
    public async Task Disabled_account_session_is_invalidated_immediately()
    {
        await using var console = await ConsoleTestServer.StartAsync();
        using var admin = await console.LoginAdminAsync();
        var user = await admin.PostAsync<UserDto>("/users", new CreateUserRequest("second", "Second-Admin-2026", ConsoleRole.Administrator));
        using var second = new AdminClient(console.BaseAddress);
        await second.LoginAsync("second", "Second-Admin-2026");
        await second.GetAsync<SessionDto>("/auth/me");

        await admin.PostAsync("/users/" + user.Id + "/disable", null);
        Assert.Equal(HttpStatusCode.Unauthorized, (await second.PostRawAsync("/auth/password", new ChangePasswordRequest("a", "b"))).StatusCode);
    }

    [Fact]
    public async Task Agent_without_console_stays_local_and_reports_not_configured()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        var status = await client.SendAsync<ManagementStatusDto>(Operations.ManagementGet, null, CancellationToken.None);
        Assert.Equal(ManagementConnectionState.NotConfigured, status.State);
        Assert.False(File.Exists(Path.Combine(agent.DataRoot, "Config", "management.dat")));
    }
}
