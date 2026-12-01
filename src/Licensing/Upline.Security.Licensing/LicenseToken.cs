using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Cryptography;

namespace Upline.Security.Licensing;

/// <summary>
/// Clés publiques d'émission des licences. Elles sont distinctes des clés qui signent les contenus
/// de détection : une fuite de l'une ne compromet pas l'autre. La clé privée n'est jamais dans le dépôt.
/// </summary>
public static class TrustedLicenseKeys
{
    /// <summary>Clé de DÉVELOPPEMENT, à remplacer par une clé de production (HSM) avant commercialisation.</summary>
    public const string DevelopmentKeyId = "upline-lic-dev-2026";

    private static readonly Dictionary<string, byte[]> Keys = new(StringComparer.Ordinal)
    {
        [DevelopmentKeyId] = Convert.FromBase64String("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0E8yoYIJ0uUNJ457mggzZZgYcgkT24hglA5xr0OKDoP0Q3025BhdnkicVIQGoD1mrdK7VqN884IWEdoFkshxwg=="),
    };

    public static LicenseKeyRing Ring { get; } = new(new TrustedKeyRing(Keys));
}

/// <summary>Trousseau des clés d'émission de licences (type distinct du trousseau des contenus signés).</summary>
public sealed record LicenseKeyRing(TrustedKeyRing Keys);

/// <summary>Contenu signé d'une licence.</summary>
public sealed record LicenseClaims(
    [property: JsonPropertyName("v")] int FormatVersion,
    [property: JsonPropertyName("lid")] string LicenseId,
    [property: JsonPropertyName("ed")] LicenseEdition Edition,
    [property: JsonPropertyName("cus")] string Customer,
    [property: JsonPropertyName("seats")] int Seats,
    [property: JsonPropertyName("iat")] DateTime IssuedAt,
    [property: JsonPropertyName("nbf")] DateTime NotBefore,
    [property: JsonPropertyName("exp")] DateTime ExpiresAt,
    [property: JsonPropertyName("mid")] string? MachineId,
    [property: JsonPropertyName("kid")] string KeyId)
{
    public const int CurrentFormatVersion = 1;
    public const int MaxSeats = 100_000;
    public const int MaxCustomerLength = 120;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (FormatVersion != CurrentFormatVersion)
        {
            errors.Add($"Format de licence {FormatVersion} non pris en charge.");
        }

        if (string.IsNullOrEmpty(LicenseId) || LicenseId.Length > 64 || !LicenseToken.LicenseIdPattern().IsMatch(LicenseId))
        {
            errors.Add("Identifiant de licence invalide.");
        }

        if (Edition == LicenseEdition.Free || !Enum.IsDefined(Edition))
        {
            errors.Add("Édition invalide.");
        }

        if (string.IsNullOrWhiteSpace(Customer) || Customer.Length > MaxCustomerLength || Customer.Any(char.IsControl))
        {
            errors.Add("Titulaire invalide.");
        }

        if (Seats is < 1 or > MaxSeats)
        {
            errors.Add("Nombre de postes invalide.");
        }

        if (IssuedAt.Kind != DateTimeKind.Utc || NotBefore.Kind != DateTimeKind.Utc || ExpiresAt.Kind != DateTimeKind.Utc)
        {
            errors.Add("Les dates de licence doivent être en UTC.");
        }

        if (ExpiresAt <= NotBefore)
        {
            errors.Add("La date d'expiration doit suivre la date de début.");
        }

        if (MachineId is not null && !LicenseToken.MachineIdPattern().IsMatch(MachineId))
        {
            errors.Add("Identifiant de poste invalide.");
        }

        return errors;
    }
}

[JsonSerializable(typeof(LicenseClaims))]
[JsonSourceGenerationOptions(UseStringEnumConverter = true, DefaultIgnoreCondition = JsonIgnoreCondition.Never)]
internal sealed partial class LicenseJsonContext : JsonSerializerContext;

/// <summary>
/// Format d'une clé de licence : <c>UPL1.&lt;contenu&gt;.&lt;signature&gt;</c> (base64url).
/// La signature ECDSA P-256 / SHA-256 couvre le texte <c>UPL1.&lt;contenu&gt;</c> : la licence se
/// vérifie entièrement hors ligne et toute modification d'un caractère l'invalide.
/// </summary>
public static partial class LicenseToken
{
    public const string Prefix = "UPL1";

    [GeneratedRegex("^[A-Z0-9][A-Z0-9-]{2,63}$", RegexOptions.CultureInvariant)]
    internal static partial Regex LicenseIdPattern();

    [GeneratedRegex("^[0-9A-F]{4}(-[0-9A-F]{4}){4}$", RegexOptions.CultureInvariant)]
    internal static partial Regex MachineIdPattern();

    /// <summary>Émet une clé (outil d'UPLINE DIGITAL uniquement : la clé privée n'est jamais chez le client).</summary>
    public static string Issue(LicenseClaims claims, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(privateKey);
        var errors = claims.Validate();
        if (errors.Count > 0)
        {
            throw new ArgumentException(string.Join(" ", errors), nameof(claims));
        }

        var payload = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(claims, LicenseJsonContext.Default.LicenseClaims));
        var signed = Prefix + "." + payload;
        var signature = privateKey.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return signed + "." + Base64Url.EncodeToString(signature);
    }

    /// <summary>
    /// Retire les espaces, retours à la ligne et lignes de commentaire (<c>#</c>) : une clé copiée
    /// depuis un courriel ou un fichier <c>.lic</c> est acceptée telle quelle.
    /// </summary>
    public static string Normalize(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var builder = new StringBuilder(text.Length);
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith('#'))
            {
                continue;
            }

            foreach (var c in trimmed.Where(c => !char.IsWhiteSpace(c)))
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    /// <summary>Vérifie le format, la signature et la cohérence d'une clé ; ne tient pas compte des dates.</summary>
    public static LicenseProblem TryRead(string text, LicenseKeyRing keys, out LicenseClaims? claims)
    {
        ArgumentNullException.ThrowIfNull(keys);
        claims = null;
        var token = Normalize(text ?? string.Empty);
        var parts = token.Split('.');
        if (parts.Length != 3 || parts[1].Length == 0 || parts[2].Length == 0)
        {
            return LicenseProblem.Malformed;
        }

        if (!string.Equals(parts[0], Prefix, StringComparison.Ordinal))
        {
            return LicenseProblem.UnsupportedFormat;
        }

        byte[] payload;
        byte[] signature;
        LicenseClaims? parsed;
        try
        {
            payload = Base64Url.DecodeFromChars(parts[1]);
            signature = Base64Url.DecodeFromChars(parts[2]);
            parsed = JsonSerializer.Deserialize(payload, LicenseJsonContext.Default.LicenseClaims);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or NotSupportedException or ArgumentException)
        {
            return LicenseProblem.Malformed;
        }

        if (parsed is null || string.IsNullOrEmpty(parsed.KeyId))
        {
            return LicenseProblem.Malformed;
        }

        if (!keys.Keys.TryGet(parsed.KeyId, out var publicKey))
        {
            return LicenseProblem.UnknownKey;
        }

        using (var verifier = new EcdsaSignatureVerifier(publicKey))
        {
            if (signature.Length != 64 || !verifier.Verify(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature))
            {
                return LicenseProblem.InvalidSignature;
            }
        }

        if (parsed.Validate().Count > 0)
        {
            return LicenseProblem.InvalidClaims;
        }

        claims = parsed;
        return LicenseProblem.None;
    }
}
