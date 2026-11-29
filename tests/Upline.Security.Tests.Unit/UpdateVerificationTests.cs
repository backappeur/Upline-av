using System.Security.Cryptography;
using System.Text.Json;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Tests.Unit;

public class UpdateVerificationTests
{
    private static readonly DateTime Now = new(2026, 11, 29, 12, 0, 0, DateTimeKind.Utc);

    private static UpdateManifestEntry Entry(string file = "upline-core.sigdb.json", string? sha = null, long size = 10, string id = "signatures-1") => new()
    {
        Id = id,
        Type = UpdateType.Signatures,
        Version = "2026.12.1.1",
        File = file,
        Sha256 = sha ?? new string('b', 64),
        Size = size,
        PublishedAt = Now.AddHours(-1),
    };

    private static UpdateManifest Manifest(params UpdateManifestEntry[] entries) => new()
    {
        Format = 1,
        Publisher = "tests",
        PublishedAt = Now.AddHours(-1),
        ExpiresAt = Now.AddDays(7),
        Packages = entries,
    };

    [Theory]
    [InlineData("../evil.json")]
    [InlineData("sub/file.json")]
    [InlineData("sub\\file.json")]
    [InlineData("C:file.json")]
    [InlineData("manifest.json")]
    [InlineData("package.sig")]
    [InlineData("")]
    [InlineData(".hidden")]
    public void Unsafe_file_names_are_rejected(string name) =>
        Assert.False(ManifestVerifier.IsSafeFileName(name));

    [Theory]
    [InlineData("upline-core.sigdb.json")]
    [InlineData("rules_2026.12.01.yar")]
    public void Simple_file_names_are_accepted(string name) =>
        Assert.True(ManifestVerifier.IsSafeFileName(name));

    [Fact]
    public void Valid_manifest_has_no_errors() =>
        Assert.Empty(ManifestVerifier.Validate(Manifest(Entry()), Now));

    [Fact]
    public void Expired_or_future_manifests_are_rejected()
    {
        Assert.Contains(ManifestVerifier.Validate(Manifest(Entry()) with { ExpiresAt = Now.AddSeconds(-1) }, Now), e => e.Contains("expiré", StringComparison.Ordinal));
        Assert.Contains(ManifestVerifier.Validate(Manifest(Entry()) with { PublishedAt = Now.AddDays(3) }, Now), e => e.Contains("futur", StringComparison.Ordinal));
    }

    [Fact]
    public void Invalid_entries_are_reported()
    {
        var errors = ManifestVerifier.Validate(Manifest(Entry(sha: "zz"), Entry(file: "../x", id: "signatures-1"), Entry(file: "big.bin", size: 0, id: "b")), Now);
        Assert.Contains(errors, e => e.Contains("SHA-256", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("dupliqué", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Nom de fichier", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Taille", StringComparison.Ordinal));
    }

    [Fact]
    public void Signed_manifest_is_verified_and_tampering_is_detected()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ring = TrustedPublisherKeys.Ring.With("unit", key.ExportSubjectPublicKeyInfo());
        var bytes = JsonSerializer.SerializeToUtf8Bytes(Manifest(Entry()), UpdateManifest.JsonOptions);
        var signature = SignedPackageVerifier.Sign(bytes, key, "unit").ToJson();

        var valid = ManifestVerifier.Verify(bytes, signature, ring, Now);
        Assert.True(valid.IsValid, valid.Step.Details);
        Assert.Single(valid.Manifest!.Packages);

        var tampered = bytes.ToArray();
        tampered[^3] ^= 0x01;
        Assert.False(ManifestVerifier.Verify(tampered, signature, ring, Now).IsValid);

        // Clé absente du trousseau du produit : refusée.
        Assert.Contains("clé inconnue", ManifestVerifier.Verify(bytes, signature, TrustedPublisherKeys.Ring, Now).Step.Details, StringComparison.Ordinal);
    }

    [Fact]
    public void Hash_and_size_must_match_manifest()
    {
        var content = "contenu"u8.ToArray();
        var entry = Entry(sha: Sha256FileHasher.Compute(content), size: content.Length);
        Assert.True(PackageVerifier.VerifyHash(entry, content).Succeeded);
        Assert.False(PackageVerifier.VerifyHash(entry with { Size = content.Length + 1 }, content).Succeeded);
        Assert.False(PackageVerifier.VerifyHash(entry with { Sha256 = new string('c', 64) }, content).Succeeded);
    }

    [Fact]
    public void Compatibility_refuses_newer_requirements_and_downgrades()
    {
        var agent = new Version(2, 1, 0);
        var engine = new Version(2, 0, 0);
        Assert.True(PackageVerifier.CheckCompatibility(Entry(), agent, engine, "2026.11.29.1").Succeeded);
        Assert.False(PackageVerifier.CheckCompatibility(Entry() with { MinAgentVersion = "3.0.0" }, agent, engine, null).Succeeded);
        Assert.False(PackageVerifier.CheckCompatibility(Entry() with { MinEngineVersion = "2.5.0" }, agent, engine, null).Succeeded);
        Assert.False(PackageVerifier.CheckCompatibility(Entry(), agent, engine, "2026.12.1.1").Succeeded);
        Assert.False(PackageVerifier.CheckCompatibility(Entry(), agent, engine, "2027.1.1.1").Succeeded);
    }

    [Theory]
    [InlineData("", UpdateSourceKind.None)]
    [InlineData("https://updates.example.com/stable/", UpdateSourceKind.Https)]
    [InlineData("http://updates.example.com/", UpdateSourceKind.Invalid)]
    [InlineData("ftp://updates.example.com/", UpdateSourceKind.Invalid)]
    [InlineData("https://u:p@updates.example.com/", UpdateSourceKind.Invalid)]
    [InlineData("https://updates.example.com/?x=1", UpdateSourceKind.Invalid)]
    [InlineData("relative/path", UpdateSourceKind.Invalid)]
    public void Update_sources_are_classified(string source, string expected) =>
        Assert.Equal(expected, UpdateSourceKind.Of(source));

    [Fact]
    public void Absolute_folder_is_a_valid_source()
    {
        var folder = OperatingSystem.IsWindows() ? @"D:\UPLINE\updates" : "/srv/upline/updates";
        Assert.Equal(UpdateSourceKind.Folder, UpdateSourceKind.Of(folder));
        Assert.Empty(new UpdateSettingsDto(folder, true, 6).Validate());
    }

    [Fact]
    public void Settings_validation_rejects_bad_interval_and_automatic_without_source()
    {
        Assert.NotEmpty(new UpdateSettingsDto(string.Empty, true, 6).Validate());
        Assert.NotEmpty(new UpdateSettingsDto(string.Empty, false, 0).Validate());
        Assert.NotEmpty(new UpdateSettingsDto(string.Empty, false, 500).Validate());
        Assert.Empty(new UpdateSettingsDto(string.Empty, false, 6).Validate());
    }
}
