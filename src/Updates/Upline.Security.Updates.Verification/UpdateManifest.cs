using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Upline.Security.Common;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;

namespace Upline.Security.Updates.Verification;

/// <summary>
/// Manifeste d'une source de mise à jour (« manifest.json », signé par « manifest.json.sig »).
/// Il décrit chaque paquet : type, version, fichier, empreinte SHA-256, taille et compatibilité.
/// </summary>
public sealed record UpdateManifest
{
    public const int CurrentFormat = 1;
    public const string FileName = "manifest.json";
    public const string SignatureFileName = FileName + SignedPackageExtensions.Signature;
    public const long MaxManifestBytes = 1024 * 1024;
    public const long MaxPackageBytes = 64L * 1024 * 1024;
    public const int MaxPackages = 32;

    public static JsonSerializerOptions JsonOptions { get; } = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
        WriteIndented = true,
    };

    public int Format { get; init; }

    public required string Publisher { get; init; }

    public string Channel { get; init; } = "stable";

    public DateTime PublishedAt { get; init; }

    /// <summary>Un manifeste expiré est refusé : empêche le rejeu indéfini d'un ancien manifeste.</summary>
    public DateTime ExpiresAt { get; init; }

    public IReadOnlyList<UpdateManifestEntry> Packages { get; init; } = [];
}

public sealed record UpdateManifestEntry
{
    public required string Id { get; init; }

    public UpdateType Type { get; init; }

    public required string Version { get; init; }

    /// <summary>Nom du fichier dans la source ; sa signature détachée est « File + .sig ».</summary>
    public required string File { get; init; }

    public required string Sha256 { get; init; }

    public long Size { get; init; }

    public DateTime PublishedAt { get; init; }

    public string? MinAgentVersion { get; init; }

    public string? MinEngineVersion { get; init; }

    public string? Notes { get; init; }

    [JsonIgnore]
    public string SignatureFile => File + SignedPackageExtensions.Signature;
}

public static class SignedPackageExtensions
{
    public const string Signature = ".sig";
}

public sealed record ManifestVerification(UpdateManifest? Manifest, UpdateStepResult Step)
{
    public bool IsValid => Manifest is not null && Step.Succeeded;
}

/// <summary>
/// Vérification du manifeste : signature d'un éditeur de confiance, format, expiration et
/// cohérence de chaque entrée (noms de fichiers sûrs, empreintes, tailles, versions).
/// </summary>
public static partial class ManifestVerifier
{
    /// <summary>Tolérance d'horloge pour la date de publication.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromHours(24);

    public static ManifestVerification Verify(byte[] manifest, byte[] signature, TrustedKeyRing keys, DateTime utcNow)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(keys);

        var status = SignedPackageVerifier.Verify(manifest, signature, keys, out var keyId);
        if (status != PackageVerificationStatus.Valid)
        {
            return Fail($"Signature du manifeste refusée ({Describe(status)}).");
        }

        UpdateManifest? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<UpdateManifest>(manifest, UpdateManifest.JsonOptions);
        }
        catch (JsonException ex)
        {
            return Fail($"Manifeste illisible : {ex.Message}");
        }

        if (parsed is null)
        {
            return Fail("Manifeste vide.");
        }

        var errors = Validate(parsed, utcNow);
        return errors.Count > 0
            ? Fail(string.Join(" ", errors))
            : new ManifestVerification(parsed, new UpdateStepResult(
                UpdatePipelineStep.Manifest,
                true,
                $"Manifeste signé par « {keyId} », publié le {parsed.PublishedAt:yyyy-MM-dd HH:mm} UTC, valable jusqu'au {parsed.ExpiresAt:yyyy-MM-dd}, {parsed.Packages.Count} paquet(s)."));
    }

    public static IReadOnlyList<string> Validate(UpdateManifest manifest, DateTime utcNow)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var errors = new List<string>();
        if (manifest.Format != UpdateManifest.CurrentFormat)
        {
            errors.Add($"Format de manifeste {manifest.Format} non pris en charge.");
        }

        if (manifest.ExpiresAt <= utcNow)
        {
            errors.Add($"Manifeste expiré depuis le {manifest.ExpiresAt:yyyy-MM-dd HH:mm} UTC.");
        }

        if (manifest.PublishedAt > utcNow + ClockSkew)
        {
            errors.Add("Date de publication du manifeste dans le futur.");
        }

        if (manifest.Packages.Count > UpdateManifest.MaxPackages)
        {
            errors.Add($"Trop de paquets ({UpdateManifest.MaxPackages} maximum).");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in manifest.Packages)
        {
            var label = entry.Id ?? "?";
            if (string.IsNullOrWhiteSpace(entry.Id) || entry.Id.Length > 128 || !ids.Add(entry.Id))
            {
                errors.Add($"Identifiant de paquet absent, trop long ou dupliqué ({label}).");
            }

            if (!Enum.IsDefined(entry.Type))
            {
                errors.Add($"Type de paquet inconnu ({label}).");
            }

            if (!System.Version.TryParse(entry.Version, out _))
            {
                errors.Add($"Version invalide ({label}).");
            }

            if (!IsSafeFileName(entry.File) || !files.Add(entry.File))
            {
                errors.Add($"Nom de fichier refusé ({label}) : un simple nom, sans chemin, est attendu.");
            }

            if (!Sha256Hash.IsValid(entry.Sha256))
            {
                errors.Add($"Empreinte SHA-256 invalide ({label}).");
            }

            if (entry.Size is <= 0 or > UpdateManifest.MaxPackageBytes)
            {
                errors.Add($"Taille invalide ({label}) : 1 octet à {UpdateManifest.MaxPackageBytes / (1024 * 1024)} Mo.");
            }

            if ((entry.MinAgentVersion is not null && !System.Version.TryParse(entry.MinAgentVersion, out _))
                || (entry.MinEngineVersion is not null && !System.Version.TryParse(entry.MinEngineVersion, out _)))
            {
                errors.Add($"Version minimale invalide ({label}).");
            }
        }

        return errors;
    }

    /// <summary>Un nom de fichier simple : ni séparateur, ni « .. », ni nom réservé, ni signature.</summary>
    public static bool IsSafeFileName(string? name) =>
        !string.IsNullOrEmpty(name)
        && SafeFileName().IsMatch(name)
        && !name.Contains("..", StringComparison.Ordinal)
        && !name.EndsWith(SignedPackageExtensions.Signature, StringComparison.OrdinalIgnoreCase)
        && !string.Equals(name, UpdateManifest.FileName, StringComparison.OrdinalIgnoreCase);

    public static string Describe(PackageVerificationStatus status) => status switch
    {
        PackageVerificationStatus.Valid => "valide",
        PackageVerificationStatus.MalformedSignature => "signature illisible",
        PackageVerificationStatus.UnknownKey => "clé inconnue",
        PackageVerificationStatus.UnsupportedAlgorithm => "algorithme non pris en charge",
        PackageVerificationStatus.InvalidSignature => "signature invalide : contenu modifié ou clé usurpée",
        _ => status.ToString(),
    };

    private static ManifestVerification Fail(string message) =>
        new(null, new UpdateStepResult(UpdatePipelineStep.Manifest, false, message));

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex SafeFileName();
}

/// <summary>Vérification d'un paquet téléchargé : signature détachée, taille et empreinte SHA-256.</summary>
public static class PackageVerifier
{
    public static UpdateStepResult VerifySignature(UpdateManifestEntry entry, byte[] content, byte[] signature, TrustedKeyRing keys)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var status = SignedPackageVerifier.Verify(content, signature, keys, out var keyId);
        return status == PackageVerificationStatus.Valid
            ? new UpdateStepResult(UpdatePipelineStep.Signature, true, $"Signature ECDSA P-256 valide (clé « {keyId} »).")
            : new UpdateStepResult(UpdatePipelineStep.Signature, false, $"Signature du paquet refusée ({ManifestVerifier.Describe(status)}).");
    }

    public static UpdateStepResult VerifyHash(UpdateManifestEntry entry, byte[] content)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(content);
        if (content.LongLength != entry.Size)
        {
            return new UpdateStepResult(UpdatePipelineStep.Hash, false, $"Taille reçue {content.LongLength} octets, {entry.Size} attendus.");
        }

        var actual = Sha256FileHasher.Compute(content);
        return Sha256FileHasher.HashesEqual(actual, entry.Sha256)
            ? new UpdateStepResult(UpdatePipelineStep.Hash, true, $"SHA-256 conforme au manifeste ({actual[..16]}…).")
            : new UpdateStepResult(UpdatePipelineStep.Hash, false, $"SHA-256 différente du manifeste ({actual[..16]}… au lieu de {entry.Sha256[..Math.Min(16, entry.Sha256.Length)]}…).");
    }

    /// <summary>Contrôle de compatibilité avec l'agent et le moteur installés ; refuse aussi les retours en arrière.</summary>
    public static UpdateStepResult CheckCompatibility(UpdateManifestEntry entry, Version agentVersion, Version engineVersion, string? currentVersion)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(agentVersion);
        ArgumentNullException.ThrowIfNull(engineVersion);
        if (entry.MinAgentVersion is not null && System.Version.Parse(entry.MinAgentVersion) > agentVersion)
        {
            return new UpdateStepResult(UpdatePipelineStep.Compatibility, false, $"Nécessite l'agent {entry.MinAgentVersion} ou plus récent (installé : {agentVersion.ToString(3)}).");
        }

        if (entry.MinEngineVersion is not null && System.Version.Parse(entry.MinEngineVersion) > engineVersion)
        {
            return new UpdateStepResult(UpdatePipelineStep.Compatibility, false, $"Nécessite le moteur {entry.MinEngineVersion} ou plus récent (installé : {engineVersion.ToString(3)}).");
        }

        if (currentVersion is not null && CompareVersions(entry.Version, currentVersion) <= 0)
        {
            return new UpdateStepResult(UpdatePipelineStep.Compatibility, false, $"Version {entry.Version} non plus récente que la version installée {currentVersion} : retour en arrière refusé.");
        }

        return new UpdateStepResult(UpdatePipelineStep.Compatibility, true, $"Compatible avec l'agent {agentVersion.ToString(3)} et le moteur {engineVersion.ToString(3)}.");
    }

    public static int CompareVersions(string left, string right) =>
        System.Version.TryParse(left, out var l) && System.Version.TryParse(right, out var r)
            ? l.CompareTo(r)
            : string.CompareOrdinal(left, right);
}
