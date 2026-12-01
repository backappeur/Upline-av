using Microsoft.Extensions.Logging.Abstractions;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Contracts.Platform;
using Upline.Security.Licensing;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Unit;

public sealed class LicenseTokenTests : IDisposable
{
    private readonly TestLicenseIssuer _issuer = new();

    public void Dispose() => _issuer.Dispose();

    [Fact]
    public void Issued_key_round_trips_with_all_claims()
    {
        var claims = TestLicenseIssuer.Claims(LicenseEdition.Server, machineId: TestLicenseIssuer.MachineId, seats: 3);
        var token = _issuer.Issue(claims);

        Assert.StartsWith("UPL1.", token, StringComparison.Ordinal);
        Assert.Equal(LicenseProblem.None, LicenseToken.TryRead(token, _issuer.Ring, out var read));
        Assert.Equal(claims, read);
    }

    [Fact]
    public void Key_copied_from_a_file_or_mail_is_accepted()
    {
        var token = _issuer.Issue();
        var pasted = "# UPLINE SECURITY — licence BUSINESS\r\n# Titulaire : ACME\r\n\r\n  " + token[..40] + "\r\n" + token[40..] + "  \r\n";
        Assert.Equal(LicenseProblem.None, LicenseToken.TryRead(pasted, _issuer.Ring, out _));
    }

    [Fact]
    public void Any_modification_of_the_content_invalidates_the_signature()
    {
        var token = _issuer.Issue(TestLicenseIssuer.Claims(LicenseEdition.Home));
        var parts = token.Split('.');
        var json = System.Text.Encoding.UTF8.GetString(System.Buffers.Text.Base64Url.DecodeFromChars(parts[1]));
        var forged = json.Replace("\"Home\"", "\"Enterprise\"", StringComparison.Ordinal);
        var tampered = $"{parts[0]}.{System.Buffers.Text.Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(forged))}.{parts[2]}";

        Assert.Equal(LicenseProblem.InvalidSignature, LicenseToken.TryRead(tampered, _issuer.Ring, out var claims));
        Assert.Null(claims);
    }

    [Fact]
    public void Keys_signed_by_an_unknown_publisher_are_refused()
    {
        using var other = new TestLicenseIssuer();
        Assert.Equal(LicenseProblem.InvalidSignature, LicenseToken.TryRead(other.Issue(), _issuer.Ring, out _));
        Assert.Equal(LicenseProblem.UnknownKey, LicenseToken.TryRead(_issuer.Issue(), TrustedLicenseKeys.Ring, out _));
    }

    [Theory]
    [InlineData("", LicenseProblem.Malformed)]
    [InlineData("ABCD-EFGH-IJKL", LicenseProblem.Malformed)]
    [InlineData("UPL1.!!!.???", LicenseProblem.Malformed)]
    [InlineData("UPL9.e30.AAAA", LicenseProblem.UnsupportedFormat)]
    public void Malformed_keys_are_refused(string key, LicenseProblem expected)
    {
        Assert.Equal(expected, LicenseToken.TryRead(key, _issuer.Ring, out _));
    }

    [Fact]
    public void Inconsistent_claims_cannot_be_issued()
    {
        var bad = TestLicenseIssuer.Claims(seats: 0);
        Assert.Throws<ArgumentException>(() => _issuer.Issue(bad));
        Assert.Throws<ArgumentException>(() => _issuer.Issue(TestLicenseIssuer.Claims(LicenseEdition.Free)));
    }

    [Fact]
    public void Machine_id_is_stable_formatted_and_not_reversible()
    {
        var id = MachineIdentityProvider.Format("6f0b8c2e-1111-2222-3333-444455556666");
        Assert.Matches("^[0-9A-F]{4}(-[0-9A-F]{4}){4}$", id);
        Assert.Equal(id, MachineIdentityProvider.Format(" 6F0B8C2E-1111-2222-3333-444455556666 "));
        Assert.DoesNotContain("6F0B", id[..4], StringComparison.Ordinal);
        Assert.Matches("^[0-9A-F]{4}(-[0-9A-F]{4}){4}$", new MachineIdentityProvider().GetMachineId());
    }
}

public class LicenseEvaluatorTests
{
    private static readonly DateTime Now = new(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static LicenseStatusDto Eval(LicenseClaims? claims = null, DateTime? trialEnds = null, DateTime? now = null, bool server = false, LicenseProblem stored = LicenseProblem.None) =>
        LicenseEvaluator.Evaluate(new LicenseInputs(claims, stored, trialEnds?.AddDays(-30), trialEnds, now ?? Now, TestLicenseIssuer.MachineId, server));

    [Fact]
    public void Without_license_the_free_edition_keeps_essential_protection()
    {
        var status = Eval();
        Assert.Equal(LicenseState.Unlicensed, status.State);
        Assert.Equal(LicenseEdition.Free, status.EffectiveEdition);
        Assert.True(status.TrialAvailable);
        Assert.True(status.Allows(LicenseFeature.OnDemandScan));
        Assert.True(status.Allows(LicenseFeature.Quarantine));
        Assert.True(status.Allows(LicenseFeature.SignatureUpdates));
        Assert.False(status.Allows(LicenseFeature.ScheduledScans));
        Assert.False(status.Allows(LicenseFeature.RealtimeProtection));
    }

    [Fact]
    public void Trial_grants_business_then_falls_back_to_free()
    {
        var trial = Eval(trialEnds: Now.AddDays(12).AddHours(-1));
        Assert.Equal(LicenseState.Trial, trial.State);
        Assert.Equal(LicenseEdition.Business, trial.EffectiveEdition);
        Assert.Equal(12, trial.DaysRemaining);
        Assert.False(trial.TrialAvailable);

        var over = Eval(trialEnds: Now.AddMinutes(-1));
        Assert.Equal(LicenseState.TrialExpired, over.State);
        Assert.Equal(LicenseEdition.Free, over.EffectiveEdition);
        Assert.False(over.TrialAvailable);
    }

    [Fact]
    public void Trial_on_windows_server_is_a_server_trial()
    {
        Assert.Equal(LicenseEdition.Server, Eval(trialEnds: Now.AddDays(5), server: true).EffectiveEdition);
    }

    [Fact]
    public void License_lifecycle_active_expiring_grace_expired()
    {
        var claims = TestLicenseIssuer.Claims(LicenseEdition.Home, expiresAt: Now.AddDays(100));
        Assert.Equal(LicenseState.Active, Eval(claims).State);
        Assert.Equal(LicenseEdition.Home, Eval(claims).EffectiveEdition);
        Assert.Equal(100, Eval(claims).DaysRemaining);

        var soon = Eval(claims, now: Now.AddDays(80));
        Assert.Equal(LicenseState.ExpiringSoon, soon.State);
        Assert.Equal(20, soon.DaysRemaining);

        var grace = Eval(claims, now: Now.AddDays(105));
        Assert.Equal(LicenseState.GracePeriod, grace.State);
        Assert.Equal(LicenseEdition.Home, grace.EffectiveEdition);
        Assert.Equal(EditionCatalog.GraceDays - 5, grace.DaysRemaining);

        var expired = Eval(claims, now: Now.AddDays(100 + EditionCatalog.GraceDays + 1));
        Assert.Equal(LicenseState.Expired, expired.State);
        Assert.Equal(LicenseEdition.Free, expired.EffectiveEdition);
        Assert.Equal(LicenseProblem.Expired, expired.Problem);
        Assert.Equal(LicenseEdition.Home, expired.Edition);
    }

    [Fact]
    public void License_bound_to_another_machine_is_not_applied()
    {
        var status = Eval(TestLicenseIssuer.Claims(machineId: "AAAA-BBBB-CCCC-DDDD-EEEE"));
        Assert.Equal(LicenseState.Invalid, status.State);
        Assert.Equal(LicenseProblem.WrongMachine, status.Problem);
        Assert.Equal(LicenseEdition.Free, status.EffectiveEdition);

        var bound = Eval(TestLicenseIssuer.Claims(machineId: TestLicenseIssuer.MachineId));
        Assert.Equal(LicenseState.Active, bound.State);
        Assert.True(bound.IsMachineBound);
    }

    [Theory]
    [InlineData(LicenseEdition.Home, false)]
    [InlineData(LicenseEdition.Business, false)]
    [InlineData(LicenseEdition.Server, true)]
    [InlineData(LicenseEdition.Enterprise, true)]
    public void Only_server_and_enterprise_cover_windows_server(LicenseEdition edition, bool allowed)
    {
        var status = Eval(TestLicenseIssuer.Claims(edition), server: true);
        Assert.Equal(allowed ? LicenseState.Active : LicenseState.Invalid, status.State);
        Assert.Equal(allowed ? LicenseProblem.None : LicenseProblem.EditionNotAllowedOnServer, status.Problem);
    }

    [Fact]
    public void License_not_yet_valid_is_not_applied_but_trial_continues()
    {
        var claims = TestLicenseIssuer.Claims(notBefore: Now.AddDays(3), expiresAt: Now.AddDays(400));
        Assert.Equal(LicenseProblem.NotYetValid, Eval(claims).Problem);
        var withTrial = Eval(claims, trialEnds: Now.AddDays(10));
        Assert.Equal(LicenseState.Trial, withTrial.State);
        Assert.Equal(LicenseProblem.NotYetValid, withTrial.Problem);
    }

    [Fact]
    public void Corrupted_stored_key_is_reported()
    {
        var status = Eval(stored: LicenseProblem.InvalidSignature);
        Assert.Equal(LicenseState.Invalid, status.State);
        Assert.Equal(LicenseEdition.Free, status.EffectiveEdition);
    }
}

public class EditionCatalogTests
{
    [Fact]
    public void Editions_are_cumulative_and_all_keep_free_features()
    {
        var ordered = EditionCatalog.Editions.OrderBy(e => e.Edition).ToList();
        for (var i = 1; i < ordered.Count; i++)
        {
            Assert.True(ordered[i - 1].Features.IsSubsetOf(ordered[i].Features), $"{ordered[i - 1].Name} ⊄ {ordered[i].Name}");
        }

        Assert.All(EditionCatalog.Editions, e => Assert.Contains(LicenseFeature.OnDemandScan, e.Features));
        Assert.All(EditionCatalog.Editions, e => Assert.Contains(LicenseFeature.SignatureUpdates, e.Features));
    }

    [Fact]
    public void Every_feature_is_described_and_sold_somewhere()
    {
        Assert.Equal(Enum.GetValues<LicenseFeature>().Order(), EditionCatalog.Features.Select(f => f.Feature).Order());
        foreach (var feature in Enum.GetValues<LicenseFeature>())
        {
            Assert.Contains(EditionCatalog.Editions, e => e.Features.Contains(feature));
        }

        Assert.Equal(LicenseEdition.Home, EditionCatalog.MinimumEditionFor(LicenseFeature.ScheduledScans));
        Assert.Equal(LicenseEdition.Server, EditionCatalog.MinimumEditionFor(LicenseFeature.ServerOperatingSystem));
        Assert.Equal(LicenseEdition.Free, EditionCatalog.MinimumEditionFor(LicenseFeature.Quarantine));
    }

    [Fact]
    public void Gated_operations_exist_or_are_future_operations()
    {
        Assert.True(Contracts.Ipc.OperationCatalog.All.ContainsKey("schedule.update"));
        Assert.All(EditionCatalog.OperationFeatures.Keys, op => Assert.False(op.EndsWith(".get", StringComparison.Ordinal)));
    }
}

public sealed class LicenseServiceTests : IDisposable
{
    private readonly TestLicenseIssuer _issuer = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "upline-tests", "lic-" + Guid.NewGuid().ToString("N"));
    private readonly ManualClock _clock = new(new DateTime(2027, 1, 10, 9, 0, 0, DateTimeKind.Utc));

    public void Dispose()
    {
        _issuer.Dispose();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private LicenseService Create(WindowsProductType type = WindowsProductType.Client) =>
        new(LicenseEnvironment.In(_dir), _issuer.Ring, new FixedMachineIdentityProvider(TestLicenseIssuer.MachineId), new FakePlatform(type), _clock, NullLogger<LicenseService>.Instance);

    [Fact]
    public async Task Activation_is_persisted_and_survives_a_restart()
    {
        var service = Create();
        var before = service.Generation;
        var result = await service.ActivateAsync(_issuer.Issue(LicenseEdition.Business), "TEST\\admin", CancellationToken.None);

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal(LicenseState.Active, result.Status.State);
        Assert.True(service.IsEnabled(LicenseFeature.ScheduledScans));
        Assert.True(service.Generation > before);

        var restarted = Create();
        Assert.Equal(LicenseEdition.Business, restarted.GetStatus().EffectiveEdition);
        Assert.Equal("UPL-TEST-000001", restarted.GetStatus().LicenseId);
    }

    [Fact]
    public async Task Refused_key_keeps_the_current_license()
    {
        var service = Create();
        Assert.True((await service.ActivateAsync(_issuer.Issue(LicenseEdition.Home), "admin", CancellationToken.None)).Succeeded);

        var wrongMachine = await service.ActivateAsync(_issuer.Issue(LicenseEdition.Enterprise, machineId: "AAAA-BBBB-CCCC-DDDD-EEEE"), "admin", CancellationToken.None);
        Assert.False(wrongMachine.Succeeded);
        Assert.Equal(LicenseProblem.WrongMachine, wrongMachine.Problem);

        var expired = await service.ActivateAsync(_issuer.Issue(TestLicenseIssuer.Claims(LicenseEdition.Enterprise, notBefore: new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), expiresAt: new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc))), "admin", CancellationToken.None);
        Assert.Equal(LicenseProblem.Expired, expired.Problem);

        var garbage = await service.ActivateAsync("UPL1.abc.def", "admin", CancellationToken.None);
        Assert.Equal(LicenseProblem.Malformed, garbage.Problem);

        Assert.Equal(LicenseEdition.Home, service.GetStatus().EffectiveEdition);
    }

    [Fact]
    public async Task Home_license_is_refused_on_windows_server()
    {
        var service = Create(WindowsProductType.Server);
        var result = await service.ActivateAsync(_issuer.Issue(LicenseEdition.Home), "admin", CancellationToken.None);
        Assert.Equal(LicenseProblem.EditionNotAllowedOnServer, result.Problem);
        Assert.True((await service.ActivateAsync(_issuer.Issue(LicenseEdition.Server), "admin", CancellationToken.None)).Succeeded);
    }

    [Fact]
    public async Task Trial_can_be_started_only_once_per_machine()
    {
        var service = Create();
        var trial = await service.StartTrialAsync("admin", CancellationToken.None);
        Assert.True(trial.Succeeded);
        Assert.Equal(LicenseState.Trial, trial.Status.State);
        Assert.Equal(EditionCatalog.TrialDays, trial.Status.DaysRemaining);

        _clock.UtcNow = _clock.UtcNow.AddDays(EditionCatalog.TrialDays + 1);
        var restarted = Create();
        Assert.Equal(LicenseState.TrialExpired, restarted.GetStatus().State);
        var again = await restarted.StartTrialAsync("admin", CancellationToken.None);
        Assert.False(again.Succeeded);
        Assert.Equal(LicenseEdition.Free, again.Status.EffectiveEdition);
    }

    [Fact]
    public async Task Deactivation_returns_to_free_edition()
    {
        var service = Create();
        await service.ActivateAsync(_issuer.Issue(LicenseEdition.Business), "admin", CancellationToken.None);
        var removed = await service.DeactivateAsync("admin", CancellationToken.None);

        Assert.True(removed.Succeeded);
        Assert.Equal(LicenseEdition.Free, removed.Status.EffectiveEdition);
        Assert.False(File.Exists(LicenseEnvironment.In(_dir).LicenseFile));
        Assert.False((await service.DeactivateAsync("admin", CancellationToken.None)).Succeeded);
    }

    [Fact]
    public async Task Setting_the_clock_back_does_not_extend_a_license()
    {
        var service = Create();
        await service.ActivateAsync(_issuer.Issue(LicenseEdition.Home, expiresAt: new DateTime(2027, 2, 1, 0, 0, 0, DateTimeKind.Utc)), "admin", CancellationToken.None);

        _clock.UtcNow = new DateTime(2027, 3, 1, 0, 0, 0, DateTimeKind.Utc);
        Assert.Equal(LicenseState.Expired, service.GetStatus().State);

        // L'utilisateur recule l'horloge système d'un mois : la licence reste expirée.
        _clock.UtcNow = new DateTime(2027, 1, 20, 0, 0, 0, DateTimeKind.Utc);
        Assert.Equal(LicenseState.Expired, Create().GetStatus().State);
    }

    [Fact]
    public void Tampered_stored_key_is_detected_at_startup()
    {
        Directory.CreateDirectory(_dir);
        var token = _issuer.Issue(LicenseEdition.Home);
        File.WriteAllText(LicenseEnvironment.In(_dir).LicenseFile, token[..^4] + "AAAA");

        var status = Create().GetStatus();
        Assert.Equal(LicenseState.Invalid, status.State);
        Assert.Equal(LicenseProblem.InvalidSignature, status.Problem);
        Assert.Equal(LicenseEdition.Free, status.EffectiveEdition);
    }

    private sealed class FakePlatform(WindowsProductType type) : IPlatformInfoProvider
    {
        public PlatformInfo GetPlatformInfo() => new("Test", "10.0", "Windows", "24H2", "26100", type, "X64", "TEST", "10.0", true);
    }
}
