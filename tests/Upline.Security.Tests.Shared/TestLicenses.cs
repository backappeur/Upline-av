using System.Security.Cryptography;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Cryptography;
using Upline.Security.Licensing;

namespace Upline.Security.Tests.Shared;

/// <summary>Émetteur de licences de test : clé éphémère, jamais la clé de l'éditeur.</summary>
public sealed class TestLicenseIssuer : IDisposable
{
    public const string KeyId = "test-license-key";
    public const string MachineId = "1234-5678-9ABC-DEF0-1234";

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TestLicenseIssuer()
    {
        Ring = new LicenseKeyRing(new TrustedKeyRing(new Dictionary<string, byte[]> { [KeyId] = _key.ExportSubjectPublicKeyInfo() }));
    }

    public LicenseKeyRing Ring { get; }

    public static LicenseClaims Claims(
        LicenseEdition edition = LicenseEdition.Business,
        DateTime? notBefore = null,
        DateTime? expiresAt = null,
        string? machineId = null,
        int seats = 25,
        string keyId = KeyId) =>
        new(
            LicenseClaims.CurrentFormatVersion,
            "UPL-TEST-000001",
            edition,
            "ACME Industries",
            seats,
            new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc),
            notBefore ?? new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc),
            expiresAt ?? new DateTime(2027, 10, 31, 23, 59, 59, DateTimeKind.Utc),
            machineId,
            keyId);

    public string Issue(LicenseClaims claims) => LicenseToken.Issue(claims, _key);

    public string Issue(LicenseEdition edition = LicenseEdition.Business, DateTime? expiresAt = null, string? machineId = null) =>
        Issue(Claims(edition, expiresAt: expiresAt, machineId: machineId));

    public void Dispose() => _key.Dispose();
}

/// <summary>Horloge réglable pour les tests d'échéance.</summary>
public sealed class ManualClock(DateTime utcNow) : Upline.Security.Common.IClock
{
    public DateTime UtcNow { get; set; } = utcNow;
}

/// <summary>Plateforme imposée : les règles de licence diffèrent entre poste de travail et Windows Server (runner CI).</summary>
public sealed class FixedPlatformInfoProvider(Upline.Security.Contracts.Platform.WindowsProductType type) : Upline.Security.Contracts.Platform.IPlatformInfoProvider
{
    public Upline.Security.Contracts.Platform.PlatformInfo GetPlatformInfo() =>
        new("Test", "10.0", type == Upline.Security.Contracts.Platform.WindowsProductType.Server ? "Windows Server 2025" : "Windows 11 Pro", "24H2", "26100", type, "X64", "TEST", "10.0", true);
}
