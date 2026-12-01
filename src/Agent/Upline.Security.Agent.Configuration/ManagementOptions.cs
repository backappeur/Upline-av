namespace Upline.Security.Agent.Configuration;

/// <summary>
/// Raccordement du poste à une console d'administration UPLINE SECURITY.
/// Sans <see cref="ServerUrl"/>, le poste reste administré localement et n'ouvre aucune connexion.
/// </summary>
public sealed class ManagementOptions
{
    /// <summary>Adresse de la console (https://…). HTTP n'est accepté que vers la machine locale (tests).</summary>
    public string? ServerUrl { get; set; }

    /// <summary>Jeton d'inscription à usage limité, utilisé une seule fois pour obtenir le secret du poste.</summary>
    public string? EnrollmentToken { get; set; }

    /// <summary>
    /// Empreinte SHA-256 (hexadécimal) du certificat de la console. Si elle est renseignée, seul ce
    /// certificat est accepté (console interne à certificat auto-signé). Sinon, validation système standard.
    /// </summary>
    public string? ServerCertificateSha256 { get; set; }

    /// <summary>Nom affiché dans la console (par défaut : nom de la machine).</summary>
    public string? DeviceName { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ServerUrl);

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!IsConfigured)
        {
            return errors;
        }

        if (!Uri.TryCreate(ServerUrl, UriKind.Absolute, out var uri) || !IsAllowedServer(uri))
        {
            errors.Add("Management:ServerUrl doit être une adresse https:// (http:// uniquement vers la machine locale).");
        }

        if (EnrollmentToken is { Length: > 128 })
        {
            errors.Add("Management:EnrollmentToken est trop long.");
        }

        if (!string.IsNullOrWhiteSpace(ServerCertificateSha256) && NormalizeThumbprint(ServerCertificateSha256) is null)
        {
            errors.Add("Management:ServerCertificateSha256 doit contenir 64 caractères hexadécimaux.");
        }

        if (DeviceName is { Length: > 64 })
        {
            errors.Add("Management:DeviceName : 64 caractères maximum.");
        }

        return errors;
    }

    public static bool IsAllowedServer(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return false;
        }

        return uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);
    }

    /// <summary>Empreinte en majuscules sans séparateurs, ou null si invalide.</summary>
    public static string? NormalizeThumbprint(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var hex = new string(value.Where(c => c is not (':' or ' ' or '-')).ToArray()).ToUpperInvariant();
        return hex.Length == 64 && hex.All(char.IsAsciiHexDigit) ? hex : null;
    }
}
