using System.Security.Cryptography;
using System.Text;

namespace Upline.Security.Console.Server.Security;

/// <summary>Secrets aléatoires (jetons, secrets de poste) et leurs empreintes.</summary>
public static class Secrets
{
    /// <summary>256 bits aléatoires encodés en base64url (43 caractères).</summary>
    public static string NewSecret() => Base64Url(RandomNumberGenerator.GetBytes(32));

    /// <summary>Empreinte SHA-256 hexadécimale. Suffisante ici : les secrets sont aléatoires (256 bits), pas des mots de passe.</summary>
    public static string Hash(string secret)
    {
        ArgumentNullException.ThrowIfNull(secret);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
    }

    public static bool HashEquals(string expectedHash, string secret) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expectedHash), Encoding.ASCII.GetBytes(Hash(secret)));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>Mots de passe des comptes de la console : PBKDF2-HMAC-SHA256, sel aléatoire de 128 bits.</summary>
public static class PasswordHasher
{
    public const int DefaultIterations = 210_000;
    public const int MinLength = 12;
    public const int MaxLength = 256;
    private const string Scheme = "pbkdf2-sha256";

    /// <summary>Réduit pour les tests uniquement.</summary>
    internal static int Iterations { get; set; } = DefaultIterations;

    public static string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        return string.Join('$', Scheme, Iterations.ToString(System.Globalization.CultureInfo.InvariantCulture), Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }

    public static bool Verify(string stored, string password)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(password);
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != Scheme || !int.TryParse(parts[1], System.Globalization.CultureInfo.InvariantCulture, out var iterations) || iterations < 1000)
        {
            return false;
        }

        var salt = Convert.FromBase64String(parts[2]);
        var expected = Convert.FromBase64String(parts[3]);
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    /// <summary>Règles minimales : 12 caractères, au moins trois familles (minuscule, majuscule, chiffre, symbole).</summary>
    public static IReadOnlyList<string> Validate(string? password)
    {
        var errors = new List<string>();
        if (password is null || password.Length < MinLength)
        {
            errors.Add($"Le mot de passe doit contenir au moins {MinLength} caractères.");
            return errors;
        }

        if (password.Length > MaxLength)
        {
            errors.Add("Mot de passe trop long.");
        }

        var families = (password.Any(char.IsLower) ? 1 : 0) + (password.Any(char.IsUpper) ? 1 : 0) +
                       (password.Any(char.IsDigit) ? 1 : 0) + (password.Any(c => !char.IsLetterOrDigit(c)) ? 1 : 0);
        if (families < 3)
        {
            errors.Add("Le mot de passe doit mélanger au moins trois types de caractères (minuscules, majuscules, chiffres, symboles).");
        }

        return errors;
    }
}
