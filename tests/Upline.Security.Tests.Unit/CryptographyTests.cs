using System.Security.Cryptography;
using System.Text;
using Upline.Security.Cryptography;

namespace Upline.Security.Tests.Unit;

public class CryptographyTests
{
    [Fact]
    public async Task Stream_hash_matches_known_vector()
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes("abc"));
        var hash = await Sha256FileHasher.ComputeAsync(stream, CancellationToken.None);
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash);
    }

    [Fact]
    public void Hash_comparison_is_normalized()
    {
        const string lower = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        Assert.True(Sha256FileHasher.HashesEqual(lower, lower.ToUpperInvariant()));
        Assert.False(Sha256FileHasher.HashesEqual(lower, "x"));
    }

    [Fact]
    public void Ecdsa_verifier_accepts_valid_and_rejects_tampered_data()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var data = Encoding.UTF8.GetBytes("{\"package\":\"signatures\",\"version\":\"2026.11.28\"}");
        var signature = key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        using var verifier = new EcdsaSignatureVerifier(key.ExportSubjectPublicKeyInfo());
        Assert.True(verifier.Verify(data, signature));

        data[5] ^= 0xFF;
        Assert.False(verifier.Verify(data, signature));
    }

    [Fact]
    public void Ecdsa_verifier_rejects_other_curves()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<CryptographicException>(() => new EcdsaSignatureVerifier(key.ExportSubjectPublicKeyInfo()));
    }
}
