using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>
/// Anti-ransomware sur l'agent complet : opérations ransomware.get / ransomware.configure, droits,
/// persistance et, sous Windows avec droits administrateur, une vraie attaque simulée (chiffrement AES
/// et renommage en série par PowerShell) arrêtée par la surveillance noyau ETW.
/// </summary>
public class RansomwareEndToEndTests
{
    private static string NewFolder(string name)
    {
        var folder = Path.Combine(Path.GetTempPath(), "upline-tests", "rw-" + Guid.NewGuid().ToString("N")[..8], name);
        Directory.CreateDirectory(folder);
        return folder;
    }

    [Fact]
    public async Task Overview_is_readable_and_configuration_requires_an_administrator()
    {
        var folder = NewFolder("Documents");
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.StandardUser);
        await using var client = await agent.ConnectAsync();

        var overview = await client.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet, null, CancellationToken.None);
        Assert.False(overview.Settings.Enabled);
        Assert.Empty(overview.Incidents);
        Assert.False(overview.MonitoringActive);

        var settings = new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [folder], [], false);
        var denied = await Assert.ThrowsAsync<AgentRequestException>(() => client.SendAsync<RansomwareSettingsDto>(Operations.RansomwareConfigure, settings, CancellationToken.None));
        Assert.Equal(ErrorCodes.AccessDenied, denied.ErrorCode);
    }

    [Fact]
    public async Task Configuration_is_validated_persisted_and_survives_a_restart()
    {
        var folder = NewFolder("Documents");
        var dataRoot = Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        var settings = new RansomwareSettingsDto(true, RansomwareAction.AlertOnly, RansomwareSensitivity.Aggressive, [folder], [], false);

        await using (var agent = await TestAgentHost.StartAsync(dataRoot, TestAgentHost.Administrator))
        {
            await using var client = await agent.ConnectAsync();
            var invalid = await Assert.ThrowsAsync<AgentRequestException>(() => client.SendAsync<RansomwareSettingsDto>(
                Operations.RansomwareConfigure, settings with { ProtectedFolders = ["relatif"] }, CancellationToken.None));
            Assert.Equal(ErrorCodes.InvalidPayload, invalid.ErrorCode);

            var saved = await client.SendAsync<RansomwareSettingsDto>(Operations.RansomwareConfigure, settings, CancellationToken.None);
            Assert.Equal([folder], saved.ProtectedFolders);
        }

        await using (var agent = await TestAgentHost.StartAsync(dataRoot, TestAgentHost.Administrator))
        {
            await using var client = await agent.ConnectAsync();
            var overview = await client.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet, null, CancellationToken.None);
            Assert.True(overview.Settings.Enabled);
            Assert.Equal(RansomwareAction.AlertOnly, overview.Settings.Action);
            Assert.Equal(RansomwareSensitivity.Aggressive, overview.Settings.Sensitivity);
            Assert.Equal([folder], overview.Settings.ProtectedFolders);

            // Jamais « actif » sans surveillance noyau réelle : hors Windows, indisponible et dit comme tel.
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(ModuleStatus.Unavailable, overview.Status);
                Assert.False(overview.MonitoringActive);
            }
        }
    }

    [Fact]
    public async Task Real_mass_encryption_is_stopped_by_kernel_monitoring_on_windows()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows() && IsElevated(), "Surveillance noyau ETW : Windows et droits administrateur requis.");

        var folder = NewFolder("Documents");
        await File.WriteAllTextAsync(Path.Combine(folder, "UPLINE-SIMULATION.txt"), "Dossier de test anti-ransomware.");
        const int total = 40;
        for (var i = 0; i < total; i++)
        {
            var header = i % 2 == 0 ? "%PDF-1.7\n"u8.ToArray() : Encoding.UTF8.GetBytes("Compte rendu " + i + "\n");
            var body = i % 2 == 0 ? RandomNumberGenerator.GetBytes(30_000) : Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Ligne de texte lisible du document.\n", 800)));
            await File.WriteAllBytesAsync(Path.Combine(folder, i % 2 == 0 ? $"facture-{i:00}.pdf" : $"notes-{i:00}.txt"), [.. header, .. body]);
        }

        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        await client.SendAsync<RansomwareSettingsDto>(Operations.RansomwareConfigure,
            new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [folder], [], false), CancellationToken.None);
        var ready = await client.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet, null, CancellationToken.None);
        Assert.True(ready.MonitoringActive, ready.StatusMessage);
        await Task.Delay(2000);

        using var simulator = Process.Start(new ProcessStartInfo("powershell.exe")
        {
            ArgumentList = { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SimulatorPath(), "-Target", folder },
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        })!;
        var output = simulator.StandardOutput.ReadToEndAsync();
        var exited = simulator.WaitForExit(60_000);
        if (!exited)
        {
            simulator.Kill(entireProcessTree: true);
        }

        RansomwareOverviewDto overview;
        var deadline = DateTime.UtcNow.AddSeconds(10);
        do
        {
            overview = await client.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet, null, CancellationToken.None);
        }
        while (overview.Incidents.Count == 0 && DateTime.UtcNow < deadline && await Delay());

        var log = await output;
        var encrypted = Directory.GetFiles(folder, "*.upline-locked").Length;
        var diagnostic = $"exited={exited} exit={(exited ? simulator.ExitCode : -1)} encrypted={encrypted}/{total} events={overview.Statistics.EventsAnalyzed} inspected={overview.Statistics.FilesInspected} status={overview.StatusMessage}\n{log}";
        var incident = Assert.Single(overview.Incidents);
        Assert.True(incident.ProcessStopped, diagnostic);
        Assert.Equal(simulator.Id, incident.ProcessId);
        Assert.Equal("powershell", incident.ProcessName, ignoreCase: true);
        Assert.False(incident.ExecutableQuarantined); // interpréteur Windows : arrêté, jamais mis en quarantaine
        Assert.DoesNotContain("Simulation terminée", log, StringComparison.Ordinal);
        Assert.True(encrypted < total, diagnostic);
        Assert.Contains(RansomwareIndicator.EncryptedContent, incident.Indicators);

        var threats = await client.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(1, 20), CancellationToken.None);
        Assert.Contains(threats.Items, t => t.ThreatName.Contains("Ransomware", StringComparison.Ordinal));
        Console.WriteLine(diagnostic);
    }

    private static async Task<bool> Delay()
    {
        await Task.Delay(250);
        return true;
    }

    private static string SimulatorPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Upline.Security.sln")))
        {
            dir = dir.Parent;
        }

        return Path.Combine(dir!.FullName, "samples", "ransomware-simulator", "simulate-ransomware.ps1");
    }

    private static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
}
