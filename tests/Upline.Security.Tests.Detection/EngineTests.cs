using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Upline.Security.Common;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;
using Upline.Security.Detection.Core;
using Upline.Security.Detection.Heuristics;
using Upline.Security.Detection.Scoring;
using Upline.Security.Detection.Signatures;
using Upline.Security.Detection.Yara;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Detection;

/// <summary>Pipeline complet construit comme dans le service (sans hôte ni base).</summary>
internal sealed class TestPipeline : IDisposable
{
    public TestPipeline()
    {
        Directory = TestSamples.CreateTempDirectory();
        var paths = new DetectionPaths(Path.Combine(Directory, "Signatures"));
        Store = new SignatureStore(paths, NullLogger<SignatureStore>.Instance);
        Yara = new YaraEngine(paths, SystemClock.Instance, NullLogger<YaraEngine>.Instance);
        Heuristics = new HeuristicEngine(SystemClock.Instance);
        IDetectionEngine[] engines =
        [
            new HashSignatureEngine(Store, SystemClock.Instance),
            new PatternSignatureEngine(Store, SystemClock.Instance),
            Yara,
            Heuristics,
        ];
        Pipeline = new DetectionPipeline(engines, new DetectionScorer(SystemClock.Instance), Store, Store, Yara, SystemClock.Instance, NullLogger<DetectionPipeline>.Instance);
    }

    public string Directory { get; }

    public SignatureStore Store { get; }

    public YaraEngine Yara { get; }

    public HeuristicEngine Heuristics { get; }

    public DetectionPipeline Pipeline { get; }

    public string Write(string name, byte[] content)
    {
        var path = Path.Combine(Directory, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    public void Dispose() => Yara.Dispose();
}

public class SignedContentTests
{
    [Fact]
    public void Bundled_signature_database_is_signed_by_trusted_key()
    {
        var (content, signature) = SignatureStore.ReadBundled();
        Assert.Equal(PackageVerificationStatus.Valid, SignedPackageVerifier.Verify(content, signature, out var keyId));
        Assert.Equal(TrustedPublisherKeys.DevelopmentKeyId, keyId);
    }

    [Fact]
    public void Bundled_yara_rules_are_signed_by_trusted_key()
    {
        var (content, signature) = YaraEngine.ReadBundled();
        Assert.Equal(PackageVerificationStatus.Valid, SignedPackageVerifier.Verify(content, signature, out _));
    }

    [Fact]
    public void Tampered_content_is_rejected()
    {
        var (content, signature) = SignatureStore.ReadBundled();
        var tampered = (byte[])content.Clone();
        tampered[^2] ^= 0x20;
        Assert.Equal(PackageVerificationStatus.InvalidSignature, SignedPackageVerifier.Verify(tampered, signature, out _));
    }

    [Fact]
    public void Content_signed_by_unknown_key_is_rejected()
    {
        var (content, _) = SignatureStore.ReadBundled();
        using var rogue = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var forged = SignedPackageVerifier.Sign(content, rogue, TrustedPublisherKeys.DevelopmentKeyId).ToJson();
        Assert.Equal(PackageVerificationStatus.InvalidSignature, SignedPackageVerifier.Verify(content, forged, out _));

        var unknown = SignedPackageVerifier.Sign(content, rogue, "rogue-key").ToJson();
        Assert.Equal(PackageVerificationStatus.UnknownKey, SignedPackageVerifier.Verify(content, unknown, out _));
    }

    [Fact]
    public void Malformed_signature_file_is_rejected()
    {
        var (content, _) = SignatureStore.ReadBundled();
        Assert.Equal(PackageVerificationStatus.MalformedSignature, SignedPackageVerifier.Verify(content, Encoding.UTF8.GetBytes("{not json"), out _));
    }

    [Fact]
    public void Tampered_installed_copy_is_replaced_by_bundled_copy()
    {
        var dir = TestSamples.CreateTempDirectory();
        var (content, signature) = SignatureStore.ReadBundled();
        static string Version(byte[] c) => SignatureStore.Parse(c).Version;

        var first = SignedContentLoader.Load(dir, SignatureStore.FileName, content, signature, Version);
        Assert.Equal(ContentOrigin.Bundled, first.Origin);

        var installed = Path.Combine(dir, SignatureStore.FileName);
        var bytes = File.ReadAllBytes(installed);
        bytes[^2] ^= 0x20;
        File.WriteAllBytes(installed, bytes);

        var second = SignedContentLoader.Load(dir, SignatureStore.FileName, content, signature, Version);
        Assert.Equal(ContentOrigin.Bundled, second.Origin);
        Assert.NotNull(second.Warning);
        Assert.Equal(content, File.ReadAllBytes(installed));

        var third = SignedContentLoader.Load(dir, SignatureStore.FileName, content, signature, Version);
        Assert.Equal(ContentOrigin.Installed, third.Origin);
        Assert.Null(third.Warning);
    }

    [Fact]
    public void Version_comparison_is_numeric()
    {
        Assert.True(SignedContentLoader.CompareVersions("2026.11.29.10", "2026.11.29.9") > 0);
        Assert.Equal(0, SignedContentLoader.CompareVersions("2026.11.29.1", "2026.11.29.1"));
    }
}

public class SignatureEngineTests
{
    [Fact]
    public async Task Eicar_is_detected_by_hash_and_pattern()
    {
        using var t = new TestPipeline();
        var path = t.Write("eicar.com", TestSamples.Eicar);

        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);

        Assert.Equal(DetectionStatus.Detected, verdict.Status);
        Assert.Contains("EICAR", verdict.ThreatName, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(TestSamples.Eicar)), verdict.Sha256);
        Assert.Equal(DetectionStatus.Detected, verdict.Engines.Single(e => e.EngineId == HashSignatureEngine.Id).Result.Status);
        Assert.Equal(DetectionStatus.Detected, verdict.Engines.Single(e => e.EngineId == PatternSignatureEngine.Id).Result.Status);
        Assert.NotEmpty(verdict.Reasons);
    }

    [Fact]
    public async Task Eicar_pattern_is_detected_even_when_hash_differs()
    {
        using var t = new TestPipeline();
        var content = TestSamples.Eicar.Concat("   \r\n"u8.ToArray()).ToArray();
        var path = t.Write("eicar-variant.txt", content);

        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);

        Assert.Equal(DetectionStatus.Detected, verdict.Status);
        Assert.Equal(DetectionStatus.Clean, verdict.Engines.Single(e => e.EngineId == HashSignatureEngine.Id).Result.Status);
        Assert.Equal(DetectionStatus.Detected, verdict.Engines.Single(e => e.EngineId == PatternSignatureEngine.Id).Result.Status);
    }

    [Fact]
    public async Task Clean_file_is_clean_when_required_engines_complete()
    {
        using var t = new TestPipeline();
        var path = t.Write("readme.txt", TestSamples.CleanText);

        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);

        Assert.True(verdict.Status == DetectionStatus.Clean, string.Join(" | ", verdict.Reasons.Concat(verdict.Engines.Select(e => e.EngineId + "=" + e.Result.Status + ":" + e.Result.Explanation))));
        Assert.False(verdict.IsThreat);
    }

    [Fact]
    public async Task Missing_file_is_an_error_never_clean()
    {
        using var t = new TestPipeline();
        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), Path.Combine(t.Directory, "absent.bin"), CancellationToken.None);
        Assert.Equal(DetectionStatus.Error, verdict.Status);
    }

    [Fact]
    public void Wildcard_pattern_matches_and_invalid_patterns_are_rejected()
    {
        var entry = new SignatureEntry { Id = "T1", ThreatName = "Test", Kind = SignatureKind.Pattern, Pattern = "55 50 4C ?? 4E 45 2D 54 45 53 54" };
        var pattern = CompiledPattern.Compile(entry);
        Assert.True(pattern.MatchesAt("xxUPLINE-TEST"u8, 2));
        Assert.True(pattern.MatchesAt("UPL!NE-TEST"u8, 0));
        Assert.False(pattern.MatchesAt("UPLINE-TESX"u8, 0));

        Assert.Throws<FormatException>(() => CompiledPattern.Compile(entry with { Pattern = "55 50 4C" }));
        Assert.Throws<FormatException>(() => CompiledPattern.Compile(entry with { Pattern = "?? 50 4C 49 4E 45 2D 54 45 53" }));
        Assert.Throws<FormatException>(() => CompiledPattern.Compile(entry with { Pattern = "55 50 4C 49 4E 45 2D 54 45 ZZ" }));
    }
}

public class HeuristicEngineTests
{
    [Fact]
    public async Task Suspicious_script_is_flagged_suspicious_never_detected()
    {
        using var t = new TestPipeline();
        var path = t.Write("loader.ps1", TestSamples.SuspiciousScript);

        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);
        var heuristic = verdict.Engines.Single(e => e.EngineId == HeuristicEngine.Id).Result;

        Assert.True(heuristic.Status == DetectionStatus.Suspicious, heuristic.Explanation);
        Assert.True(heuristic.ConfidenceScore <= 0.85);
        Assert.NotEqual(DetectionStatus.Clean, verdict.Status);
        Assert.Contains(verdict.Reasons, r => r.Contains("encod", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Double_extension_with_rtlo_is_reported()
    {
        using var t = new TestPipeline();
        var path = t.Write("facture‮fdp.exe", TestSamples.CleanText);
        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);
        var heuristic = verdict.Engines.Single(e => e.EngineId == HeuristicEngine.Id).Result;
        Assert.Equal(DetectionStatus.Suspicious, heuristic.Status);
        Assert.Contains("inversion", heuristic.Explanation, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Plain_text_has_no_heuristic_indicator()
    {
        using var t = new TestPipeline();
        var path = t.Write("notes.txt", TestSamples.CleanText);
        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);
        Assert.Equal(DetectionStatus.Clean, verdict.Engines.Single(e => e.EngineId == HeuristicEngine.Id).Result.Status);
    }
}

public class DetectionScorerTests
{
    private static readonly DateTime Now = new(2026, 11, 29, 12, 0, 0, DateTimeKind.Utc);
    private static readonly string Sha = new('a', 64);
    private readonly DetectionScorer _scorer = new(SystemClock.Instance);

    private static EngineVerdict Engine(string id, bool required, DetectionStatus status, double confidence = 0, string? name = null) =>
        new(id, "2.0.0", required, new DetectionResult(id, status, confidence, status == DetectionStatus.Detected ? ThreatSeverity.High : ThreatSeverity.Low, $"{id}: {status}", Now, name));

    private static EngineVerdict[] AllClean() =>
    [
        Engine(HashSignatureEngine.Id, true, DetectionStatus.Clean),
        Engine(PatternSignatureEngine.Id, true, DetectionStatus.Clean),
        Engine(HeuristicEngine.Id, false, DetectionStatus.Clean),
    ];

    [Fact]
    public void All_required_engines_clean_gives_clean() =>
        Assert.Equal(DetectionStatus.Clean, _scorer.Score("f", Sha, 1, AllClean(), null, Now).Status);

    [Fact]
    public void Required_engine_error_never_gives_clean()
    {
        var results = AllClean();
        results[1] = Engine(PatternSignatureEngine.Id, true, DetectionStatus.Error);
        Assert.Equal(DetectionStatus.Error, _scorer.Score("f", Sha, 1, results, null, Now).Status);
    }

    [Fact]
    public void Missing_required_engine_gives_inconclusive()
    {
        var results = AllClean().Where(r => r.EngineId != HashSignatureEngine.Id).ToList();
        Assert.Equal(DetectionStatus.Inconclusive, _scorer.Score("f", Sha, 1, results, null, Now).Status);
    }

    [Fact]
    public void Optional_engine_error_does_not_block_clean()
    {
        var results = AllClean().Append(Engine(YaraEngine.Id, false, DetectionStatus.Error)).ToList();
        Assert.Equal(DetectionStatus.Clean, _scorer.Score("f", Sha, 1, results, null, Now).Status);
    }

    [Fact]
    public void Heuristic_alone_is_suspicious_never_detected()
    {
        var results = AllClean();
        results[2] = Engine(HeuristicEngine.Id, false, DetectionStatus.Suspicious, 0.8, "Heur.Script");
        var verdict = _scorer.Score("f", Sha, 1, results, null, Now);
        Assert.Equal(DetectionStatus.Suspicious, verdict.Status);
    }

    [Fact]
    public void Detection_wins_even_if_another_required_engine_failed()
    {
        var results = AllClean();
        results[0] = Engine(HashSignatureEngine.Id, true, DetectionStatus.Detected, 1, "UPL.Test.EICAR");
        results[1] = Engine(PatternSignatureEngine.Id, true, DetectionStatus.Error);
        var verdict = _scorer.Score("f", Sha, 1, results, null, Now);
        Assert.Equal(DetectionStatus.Detected, verdict.Status);
        Assert.Equal("UPL.Test.EICAR", verdict.ThreatName);
    }

    [Fact]
    public void Known_good_file_is_clean()
    {
        var results = AllClean();
        results[2] = Engine(HeuristicEngine.Id, false, DetectionStatus.Suspicious, 0.8, "Heur.Script");
        Assert.Equal(DetectionStatus.Clean, _scorer.Score("f", Sha, 1, results, "Fichier système connu", Now).Status);
    }
}

public class YaraEngineTests
{
    [Fact]
    public async Task Yara_engine_reports_unavailable_honestly_or_detects_eicar()
    {
        using var t = new TestPipeline();
        await t.Yara.InitializeAsync(CancellationToken.None);
        var health = await ((IDetectionEngine)t.Yara).GetHealthAsync(CancellationToken.None);

        if (!OperatingSystem.IsWindows())
        {
            // libyara n'est livrée que pour Windows x64 : le moteur doit le dire, jamais faire semblant.
            Assert.False(health.IsOperational);
            return;
        }

        Assert.True(health.IsOperational, health.Message);
        Assert.True(t.Yara.RuleCount >= 3);
        var path = t.Write("eicar.com", TestSamples.Eicar);
        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);
        var yara = verdict.Engines.Single(e => e.EngineId == YaraEngine.Id).Result;
        Assert.Equal(DetectionStatus.Detected, yara.Status);
    }

    [Fact]
    public async Task Yara_flags_suspicious_script_on_windows()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "libyara n'est disponible que sous Windows x64.");
        using var t = new TestPipeline();
        await t.Yara.InitializeAsync(CancellationToken.None);
        var path = t.Write("loader.ps1", TestSamples.SuspiciousScript);
        var verdict = await t.Pipeline.AnalyzeFileAsync(Guid.NewGuid(), path, CancellationToken.None);
        var yara = verdict.Engines.Single(e => e.EngineId == YaraEngine.Id).Result;
        Assert.Equal(DetectionStatus.Suspicious, yara.Status);
    }
}
