using System.Security.Cryptography;

namespace Upline.Security.Cryptography;

/// <summary>
/// Vérification de signatures ECDSA P-256 / SHA-256 (format IEEE P1363) avec une clé
/// publique SubjectPublicKeyInfo. Servira au pipeline de mises à jour (V2.0).
/// Aucune clé privée n'est jamais présente sur le poste.
/// </summary>
public sealed class EcdsaSignatureVerifier : IDisposable
{
    private readonly ECDsa _publicKey;

    public EcdsaSignatureVerifier(ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        _publicKey = ECDsa.Create();
        _publicKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
        if (_publicKey.KeySize != 256)
        {
            _publicKey.Dispose();
            throw new CryptographicException("Seules les clés ECDSA P-256 sont acceptées.");
        }
    }

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        _publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public void Dispose() => _publicKey.Dispose();
}
