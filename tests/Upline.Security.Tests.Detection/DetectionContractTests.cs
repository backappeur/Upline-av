using System.Text;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Tests.Detection;

/// <summary>Invariants des contrats de détection (le moteur arrive en V2.0).</summary>
public class DetectionContractTests
{
    // Fichier de test standard EICAR (inoffensif), reconstitué en mémoire uniquement.
    private static readonly string Eicar = string.Concat(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    [Theory]
    [InlineData(-0.01)]
    [InlineData(1.01)]
    [InlineData(double.NaN)]
    public void Confidence_must_be_between_zero_and_one(double confidence)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new DetectionResult("engine", DetectionStatus.Clean, confidence, ThreatSeverity.Unknown, "x", DateTime.UtcNow));
    }

    [Theory]
    [InlineData(DetectionStatus.Detected)]
    [InlineData(DetectionStatus.Suspicious)]
    public void Detection_must_name_the_threat(DetectionStatus status)
    {
        Assert.Throws<ArgumentException>(() =>
            new DetectionResult("engine", status, 0.9, ThreatSeverity.High, "x", DateTime.UtcNow));
    }

    [Fact]
    public void Detection_requires_explanation_and_utc_date()
    {
        Assert.Throws<ArgumentException>(() => new DetectionResult("engine", DetectionStatus.Clean, 0, ThreatSeverity.Unknown, " ", DateTime.UtcNow));
        Assert.Throws<ArgumentException>(() => new DetectionResult("engine", DetectionStatus.Clean, 0, ThreatSeverity.Unknown, "x", DateTime.Now));
    }

    [Fact]
    public void ScanContext_normalizes_hash_and_rejects_invalid_values()
    {
        var context = new ScanContext(Guid.NewGuid(), "/tmp/a", new string('A', 64), 10, DateTime.UtcNow);
        Assert.Equal(new string('a', 64), context.Sha256);
        Assert.Throws<ArgumentException>(() => new ScanContext(Guid.Empty, "/tmp/a", new string('a', 64), 10, DateTime.UtcNow));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ScanContext(Guid.NewGuid(), "/tmp/a", new string('a', 64), -1, DateTime.UtcNow));
        Assert.Throws<FormatException>(() => new ScanContext(Guid.NewGuid(), "/tmp/a", "nothex", 10, DateTime.UtcNow));
    }

    [Fact]
    public void Eicar_reference_hash_is_stable()
    {
        // Empreinte de référence publiée du fichier EICAR (68 octets) : servira aux tests du moteur de signatures.
        Assert.Equal(68, Eicar.Length);
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", Sha256FileHasher.Compute(Encoding.ASCII.GetBytes(Eicar)));
    }

    [Fact]
    public void Inconclusive_is_distinct_from_clean()
    {
        Assert.NotEqual(DetectionStatus.Clean, DetectionStatus.Inconclusive);
        Assert.Equal(5, Enum.GetValues<DetectionStatus>().Length);
    }
}
