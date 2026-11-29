using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Signatures;
using Upline.Security.Tests.Shared;
using Upline.Security.Updates.Core;

namespace Upline.Security.Tests.Integration;

/// <summary>
/// Pipeline de mise à jour de bout en bout sur l'agent complet, avec une source signée par une
/// clé de test : installation, refus (altération, empreinte, compatibilité, clé, expiration),
/// retour arrière après un autocontrôle raté, persistance, droits et cycle automatique.
/// </summary>
public class UpdatesEndToEndTests
{
    private const string Bundled = "2026.11.29.1";
    private const string Next = "2026.12.01.1";

    private static Task<TestAgentHost> StartAsync(TestUpdateFeed feed, string? dataRoot = null, ClientIdentity? identity = null) =>
        TestAgentHost.StartAsync(dataRoot, identity ?? TestAgentHost.Administrator, configure: s => s.AddSingleton(feed.Keys));

    private static async Task<UpdateCheckResult> ConfigureAndCheckAsync(AgentPipeClient client, TestUpdateFeed feed)
    {
        await client.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, new UpdateSettingsDto(feed.Directory, false, 6), CancellationToken.None);
        return await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
    }

    private static string InstalledSignaturesVersion(TestAgentHost agent) =>
        SignatureStore.Parse(File.ReadAllBytes(Path.Combine(agent.DataRoot, "Signatures", SignatureStore.FileName))).Version;

    [Fact]
    public async Task Check_without_source_says_so_instead_of_pretending()
    {
        using var feed = new TestUpdateFeed();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
        Assert.False(check.Succeeded);
        Assert.Empty(check.Available);
        Assert.Contains("Aucune source", check.Message, StringComparison.Ordinal);

        var overview = await client.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, CancellationToken.None);
        Assert.Equal(Bundled, overview.State.SignaturesVersion);
        Assert.Equal(string.Empty, overview.Settings.Source);
        Assert.Null(overview.NextAutomaticCheckAt);
    }

    [Fact]
    public async Task Valid_signature_update_goes_through_every_step_and_is_persisted()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();
        var events = new List<string>();
        client.NotificationReceived += (_, n) =>
        {
            lock (events)
            {
                events.Add(n.EventType);
            }
        };

        var check = await ConfigureAndCheckAsync(client, feed);
        Assert.True(check.Succeeded, check.Message);
        var offer = Assert.Single(check.Available, a => a.Type == UpdateType.Signatures);
        Assert.Equal(Next, offer.Version);
        Assert.Equal(Bundled, offer.CurrentVersion);
        Assert.True(offer.IsSupported);

        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id), CancellationToken.None);
        Assert.True(result.Status == UpdateStatus.Completed, result.Message);
        var steps = result.Steps!.Select(s => s.Step).ToList();
        Assert.Equal(
            [UpdatePipelineStep.Availability, UpdatePipelineStep.Manifest, UpdatePipelineStep.Download, UpdatePipelineStep.Signature,
             UpdatePipelineStep.Hash, UpdatePipelineStep.Compatibility, UpdatePipelineStep.Installation, UpdatePipelineStep.Health, UpdatePipelineStep.Validation],
            steps);
        Assert.All(result.Steps!, s => Assert.True(s.Succeeded, s.Details));

        // Actif en mémoire, persisté sur disque et dans la base.
        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(Next, health.DetectionContent!.SignaturesVersion);
        Assert.Equal(Next, InstalledSignaturesVersion(agent));
        await using (var db = agent.CreateDbContext())
        {
            Assert.Equal(Next, (await db.SignatureVersions.SingleAsync(s => s.IsActive)).Version);
            Assert.Equal(UpdateStatus.Completed, (await db.UpdateHistory.SingleAsync()).Status);
            Assert.Equal(9, await db.UpdateVerification.CountAsync());
            Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == "UpdateCompleted");
        }

        // Déjà à jour : plus rien n'est proposé, et réappliquer est refusé.
        var again = await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
        Assert.DoesNotContain(again.Available, a => a.Type == UpdateType.Signatures);
        var reapply = await client.SendRawAsync(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, reapply.ErrorCode);

        await Task.Delay(200);
        lock (events)
        {
            Assert.Contains(NotificationTypes.UpdateAvailable, events);
            Assert.Contains(NotificationTypes.UpdateCompleted, events);
        }
    }

    [Fact]
    public async Task Update_survives_restart_because_installed_copy_is_newer_than_bundled()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next));
        feed.Publish();
        string dataRoot;
        await using (var agent = await StartAsync(feed))
        {
            dataRoot = agent.DataRoot;
            await using var client = await agent.ConnectAsync();
            var check = await ConfigureAndCheckAsync(client, feed);
            var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(check.Available.Single(a => a.Type == UpdateType.Signatures).Id), CancellationToken.None);
            Assert.Equal(UpdateStatus.Completed, result.Status);
        }

        await using var restarted = await StartAsync(feed, dataRoot);
        await using var again = await restarted.ConnectAsync();
        var health = await again.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(Next, health.DetectionContent!.SignaturesVersion);
    }

    [Fact]
    public async Task Package_modified_after_signing_is_refused_and_nothing_changes()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next), tamper: true);
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(check.Available.Single(a => a.Type == UpdateType.Signatures).Id), CancellationToken.None);

        Assert.Equal(UpdateStatus.Failed, result.Status);
        var failed = result.Steps!.Single(s => !s.Succeeded);
        Assert.Equal(UpdatePipelineStep.Signature, failed.Step);
        Assert.DoesNotContain(result.Steps!, s => s.Step == UpdatePipelineStep.Installation);
        Assert.Equal(Bundled, InstalledSignaturesVersion(agent));
        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(Bundled, health.DetectionContent!.SignaturesVersion);
    }

    [Fact]
    public async Task Hash_mismatch_with_manifest_is_refused()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next), overrideSha256: new string('a', 64));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(check.Available.Single(a => a.Type == UpdateType.Signatures).Id), CancellationToken.None);

        Assert.Equal(UpdateStatus.Failed, result.Status);
        Assert.Equal(UpdatePipelineStep.Hash, result.Steps!.Single(s => !s.Succeeded).Step);
        Assert.Equal(Bundled, InstalledSignaturesVersion(agent));
    }

    [Fact]
    public async Task Incompatible_package_is_refused_at_compatibility_step()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next), minAgentVersion: "99.0.0");
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(check.Available.Single(a => a.Type == UpdateType.Signatures).Id), CancellationToken.None);

        Assert.Equal(UpdateStatus.Failed, result.Status);
        var failed = result.Steps!.Single(s => !s.Succeeded);
        Assert.Equal(UpdatePipelineStep.Compatibility, failed.Step);
        Assert.Contains("99.0.0", failed.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Content_failing_self_test_is_rolled_back_in_memory_and_on_disk()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.SignaturesWithoutEicar(Next));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(check.Available.Single(a => a.Type == UpdateType.Signatures).Id), CancellationToken.None);

        Assert.Equal(UpdateStatus.RolledBack, result.Status);
        Assert.Contains(result.Steps!, s => s.Step == UpdatePipelineStep.Installation && s.Succeeded);
        Assert.Contains(result.Steps!, s => s.Step == UpdatePipelineStep.Health && !s.Succeeded && s.Details.Contains("EICAR", StringComparison.Ordinal));
        Assert.Contains(result.Steps!, s => s.Step == UpdatePipelineStep.Rollback && s.Succeeded);

        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(Bundled, health.DetectionContent!.SignaturesVersion);
        Assert.Equal(Bundled, InstalledSignaturesVersion(agent));
        var signatures = Path.Combine(agent.DataRoot, "Signatures", SignatureStore.FileName);
        Assert.Equal(PackageVerificationStatus.Valid, SignedPackageVerifier.Verify(File.ReadAllBytes(signatures), File.ReadAllBytes(signatures + ".sig"), out _));
        await using var db = agent.CreateDbContext();
        Assert.Equal(UpdateStatus.RolledBack, (await db.UpdateHistory.SingleAsync()).Status);
        Assert.Contains(await db.ActivityLogs.ToListAsync(), l => l.EventType == "UpdateRolledBack");
    }

    [Fact]
    public async Task Manifest_signed_by_unknown_key_or_expired_is_refused()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next));
        using var rogue = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        feed.Publish(signWith: rogue);
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var forged = await ConfigureAndCheckAsync(client, feed);
        Assert.False(forged.Succeeded);
        Assert.Empty(forged.Available);
        Assert.Contains("Signature du manifeste refusée", forged.Message, StringComparison.Ordinal);

        feed.ExpiresAt = DateTime.UtcNow.AddDays(-1);
        feed.Publish();
        var expired = await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
        Assert.False(expired.Succeeded);
        Assert.Contains("expiré", expired.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Older_or_equal_versions_are_never_offered()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, "2026.01.01.1", TestUpdateFeed.Signatures("2026.01.01.1"));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        Assert.True(check.Succeeded, check.Message);
        Assert.DoesNotContain(check.Available, a => a.Type == UpdateType.Signatures);
    }

    [Fact]
    public async Task Agent_packages_are_listed_but_never_installed()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Agent, "9.0.0", [1, 2, 3, 4], file: "upline-agent-9.0.0.msi");
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var offer = Assert.Single(check.Available);
        Assert.False(offer.IsSupported);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id), CancellationToken.None);
        Assert.Equal(UpdateStatus.Failed, result.Status);
        Assert.Equal(UpdatePipelineStep.Compatibility, Assert.Single(result.Steps!).Step);
    }

    [Fact]
    public async Task Standard_user_can_check_but_not_install_or_configure()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using (var admin = await agent.ConnectAsync())
        {
            await admin.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, new UpdateSettingsDto(feed.Directory, false, 6), CancellationToken.None);
        }

        agent.Identity!.Identity = TestAgentHost.StandardUser;
        await using var client = await agent.ConnectAsync();
        var check = await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
        Assert.True(check.Succeeded, check.Message);

        var apply = await client.SendRawAsync(Operations.UpdatesApply, new UpdateApplyRequest(check.Available[0].Id), CancellationToken.None);
        Assert.Equal(ErrorCodes.AccessDenied, apply.ErrorCode);
        var configure = await client.SendRawAsync(Operations.UpdatesConfigure, new UpdateSettingsDto(string.Empty, false, 6), CancellationToken.None);
        Assert.Equal(ErrorCodes.AccessDenied, configure.ErrorCode);
        var overview = await client.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, CancellationToken.None);
        Assert.Equal(Bundled, overview.State.SignaturesVersion);
    }

    [Theory]
    [InlineData("http://updates.example.invalid/feed")]
    [InlineData("relative/folder")]
    [InlineData("https://user:secret@updates.example.invalid/")]
    public async Task Unsafe_sources_are_rejected(string source)
    {
        using var feed = new TestUpdateFeed();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();
        var response = await client.SendRawAsync(Operations.UpdatesConfigure, new UpdateSettingsDto(source, false, 6), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);
    }

    [Fact]
    public async Task Automatic_cycle_installs_supported_updates_only_when_enabled()
    {
        using var feed = new TestUpdateFeed();
        feed.Add(UpdateType.Signatures, Next, TestUpdateFeed.Signatures(Next));
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();
        var service = agent.Host.Services.GetRequiredService<UpdateService>();

        await client.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, new UpdateSettingsDto(feed.Directory, false, 6), CancellationToken.None);
        Assert.Empty(await service.RunAutomaticCycleAsync(force: true, CancellationToken.None));

        await client.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, new UpdateSettingsDto(feed.Directory, true, 6), CancellationToken.None);
        var results = await service.RunAutomaticCycleAsync(force: true, CancellationToken.None);
        Assert.Contains(results, r => r.Status == UpdateStatus.Completed);
        Assert.Equal(Next, InstalledSignaturesVersion(agent));

        var overview = await client.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, CancellationToken.None);
        Assert.NotNull(overview.NextAutomaticCheckAt);
        Assert.Contains(overview.History, h => h.Status == UpdateStatus.Completed && h.ToVersion == Next);
    }

    [Fact]
    public async Task Yara_rules_update_compiles_self_tests_and_activates_on_windows()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "libyara n'est livrée que pour Windows x64.");
        using var feed = new TestUpdateFeed();
        const string extra = "\nrule UPL_Test_Update_Marker\n{\n    meta:\n        verdict = \"suspicious\"\n    strings:\n        $a = \"UPLINE-UPDATE-MARKER-7f3a\"\n    condition:\n        $a\n}\n";
        feed.Add(UpdateType.YaraRules, Next, TestUpdateFeed.YaraRules(Next, extra), file: "upline-core-next.yar");
        feed.Publish();
        await using var agent = await StartAsync(feed);
        await using var client = await agent.ConnectAsync();

        var check = await ConfigureAndCheckAsync(client, feed);
        var offer = check.Available.Single(a => a.Type == UpdateType.YaraRules);
        Assert.True(offer.IsSupported);
        var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id), CancellationToken.None);
        Assert.True(result.Status == UpdateStatus.Completed, result.Message);

        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal(Next, health.DetectionContent!.YaraRulesVersion);
        Assert.Equal(4, health.DetectionContent.YaraRuleCount);
    }

    /// <summary>
    /// La source de démonstration livrée dans le dépôt (samples/update-feed) est signée avec la clé
    /// de développement intégrée au produit : elle doit passer tout le pipeline sans trousseau de test.
    /// </summary>
    [Fact]
    public async Task Bundled_demo_feed_signed_with_product_key_installs()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "samples", "update-feed")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        var source = Path.Combine(dir!.FullName, "samples", "update-feed");
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        await client.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, new UpdateSettingsDto(source, false, 6), CancellationToken.None);

        var check = await client.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, CancellationToken.None);
        Assert.True(check.Succeeded, check.Message);
        Assert.Equal(OperatingSystem.IsWindows(), check.Available.Single(a => a.Type == UpdateType.YaraRules).IsSupported);

        foreach (var offer in check.Available.Where(a => a.IsSupported))
        {
            var result = await client.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id), CancellationToken.None);
            Assert.True(result.Status == UpdateStatus.Completed, result.Message);
        }

        var health = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.Equal("2026.11.30.1", health.DetectionContent!.SignaturesVersion);
        Assert.Equal(3, health.DetectionContent.SignatureCount);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal("2026.11.30.1", health.DetectionContent.YaraRulesVersion);
        }
    }
}
