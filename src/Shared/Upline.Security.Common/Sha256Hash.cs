using System.Diagnostics.CodeAnalysis;

namespace Upline.Security.Common;

/// <summary>
/// Normalisation des empreintes SHA-256 : 64 caractères hexadécimaux en minuscules.
/// Une empreinte seule ne constitue jamais une détection.
/// </summary>
public static class Sha256Hash
{
    public const int HexLength = 64;

    public static bool IsValid([NotNullWhen(true)] string? value)
    {
        if (value is null || value.Length != HexLength)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Retourne l'empreinte normalisée ou lève une exception si elle est invalide.</summary>
    public static string Normalize(string value)
    {
        var trimmed = value?.Trim() ?? throw new ArgumentNullException(nameof(value));
        if (!IsValid(trimmed))
        {
            throw new FormatException("Empreinte SHA-256 invalide : 64 caractères hexadécimaux attendus.");
        }

        return trimmed.ToLowerInvariant();
    }

    public static bool TryNormalize(string? value, [NotNullWhen(true)] out string? normalized)
    {
        var trimmed = value?.Trim();
        if (IsValid(trimmed))
        {
            normalized = trimmed.ToLowerInvariant();
            return true;
        }

        normalized = null;
        return false;
    }

    public static string FromBytes(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != 32)
        {
            throw new ArgumentException("Un SHA-256 fait 32 octets.", nameof(hash));
        }

        return Convert.ToHexStringLower(hash);
    }
}
