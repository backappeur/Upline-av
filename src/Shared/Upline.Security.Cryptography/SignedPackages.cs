using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Upline.Security.Cryptography;

/// <summary>Clés publiques des éditeurs de confiance (bases de signatures, règles YARA, mises à jour).</summary>
public static class TrustedPublisherKeys
{
    /// <summary>
    /// Clé de DÉVELOPPEMENT. Elle devra être remplacée par une clé de production (HSM / poste hors
    /// ligne) avant toute commercialisation ; la clé privée n'est jamais dans le dépôt.
    /// </summary>
    public const string DevelopmentKeyId = "upline-dev-2026";

    private static readonly Dictionary<string, string> Keys = new(StringComparer.Ordinal)
    {
        [DevelopmentKeyId] = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi/K8ngoPC8woJM+QBAtiJWZukC9oaSCBNNqJjAj5HkicyrcCuJfw7E0GoP5jx4lLiIKXloCGCDi2bPArQ6I2Yw==",
    };

    public static IReadOnlyCollection<string> KeyIds => Keys.Keys;

    /// <summary>Trousseau contenant uniquement les clés intégrées au produit.</summary>
    public static TrustedKeyRing Ring { get; } = new(Keys.ToDictionary(k => k.Key, k => Convert.FromBase64String(k.Value), StringComparer.Ordinal));

    public static bool TryGet(string keyId, out byte[] subjectPublicKeyInfo)
    {
        if (Keys.TryGetValue(keyId, out var base64))
        {
            subjectPublicKeyInfo = Convert.FromBase64String(base64);
            return true;
        }

        subjectPublicKeyInfo = [];
        return false;
    }
}

/// <summary>
/// Ensemble des clés publiques de confiance utilisé pour vérifier un contenu. En production, il
/// contient uniquement les clés intégrées (<see cref="TrustedPublisherKeys.Ring"/>) ; les tests
/// peuvent en construire un avec une clé éphémère.
/// </summary>
public sealed class TrustedKeyRing
{
    private readonly Dictionary<string, byte[]> _keys;

    public TrustedKeyRing(IReadOnlyDictionary<string, byte[]> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = keys.ToDictionary(k => k.Key, k => k.Value.ToArray(), StringComparer.Ordinal);
    }

    public IReadOnlyCollection<string> KeyIds => _keys.Keys;

    public bool TryGet(string keyId, out byte[] subjectPublicKeyInfo)
    {
        if (_keys.TryGetValue(keyId, out var key))
        {
            subjectPublicKeyInfo = key;
            return true;
        }

        subjectPublicKeyInfo = [];
        return false;
    }

    /// <summary>Copie du trousseau augmentée d'une clé (tests et outils d'édition uniquement).</summary>
    public TrustedKeyRing With(string keyId, byte[] subjectPublicKeyInfo)
    {
        var copy = new Dictionary<string, byte[]>(_keys, StringComparer.Ordinal) { [keyId] = subjectPublicKeyInfo };
        return new TrustedKeyRing(copy);
    }
}

/// <summary>Signature détachée d'un paquet (fichier « .sig » au format JSON).</summary>
public sealed record PackageSignature(
    [property: JsonPropertyName("keyId")] string KeyId,
    [property: JsonPropertyName("algorithm")] string Algorithm,
    [property: JsonPropertyName("signature")] string Signature)
{
    public const string EcdsaP256Sha256 = "ECDSA-P256-SHA256";

    public static PackageSignature Parse(ReadOnlySpan<byte> json)
    {
        var parsed = JsonSerializer.Deserialize(json, PackageSignatureJsonContext.Default.PackageSignature)
            ?? throw new CryptographicException("Signature de paquet vide.");
        return parsed;
    }

    public byte[] ToJson() => JsonSerializer.SerializeToUtf8Bytes(this, PackageSignatureJsonContext.Default.PackageSignature);
}

[JsonSerializable(typeof(PackageSignature))]
[JsonSourceGenerationOptions(WriteIndented = true)]
internal sealed partial class PackageSignatureJsonContext : JsonSerializerContext;

public enum PackageVerificationStatus
{
    Valid = 0,
    MalformedSignature = 1,
    UnknownKey = 2,
    UnsupportedAlgorithm = 3,
    InvalidSignature = 4,
}

/// <summary>
/// Vérifie qu'un contenu a été signé par un éditeur de confiance. Aucun contenu non signé
/// ou signé par une clé inconnue n'est jamais chargé par les moteurs.
/// </summary>
public static class SignedPackageVerifier
{
    public static PackageVerificationStatus Verify(ReadOnlySpan<byte> content, ReadOnlySpan<byte> signatureFile, out string? keyId) =>
        Verify(content, signatureFile, TrustedPublisherKeys.Ring, out keyId);

    public static PackageVerificationStatus Verify(ReadOnlySpan<byte> content, ReadOnlySpan<byte> signatureFile, TrustedKeyRing keys, out string? keyId)
    {
        ArgumentNullException.ThrowIfNull(keys);
        keyId = null;
        PackageSignature signature;
        byte[] raw;
        try
        {
            signature = PackageSignature.Parse(signatureFile);
            raw = Convert.FromBase64String(signature.Signature);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException or ArgumentNullException)
        {
            return PackageVerificationStatus.MalformedSignature;
        }

        keyId = signature.KeyId;
        if (!string.Equals(signature.Algorithm, PackageSignature.EcdsaP256Sha256, StringComparison.Ordinal))
        {
            return PackageVerificationStatus.UnsupportedAlgorithm;
        }

        if (!keys.TryGet(signature.KeyId, out var publicKey))
        {
            return PackageVerificationStatus.UnknownKey;
        }

        using var verifier = new EcdsaSignatureVerifier(publicKey);
        return verifier.Verify(content, raw) ? PackageVerificationStatus.Valid : PackageVerificationStatus.InvalidSignature;
    }

    /// <summary>Signe un contenu (outil d'édition uniquement : la clé privée n'est jamais sur un poste client).</summary>
    public static PackageSignature Sign(ReadOnlySpan<byte> content, ECDsa privateKey, string keyId)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        var raw = privateKey.SignData(content, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new PackageSignature(keyId, PackageSignature.EcdsaP256Sha256, Convert.ToBase64String(raw));
    }
}
