using System.Text.Json;
using System.Text.Json.Serialization;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Signatures;

public enum SignatureKind
{
    /// <summary>Empreinte SHA-256 exacte du fichier.</summary>
    Sha256 = 0,

    /// <summary>Séquence d'octets (avec jokers « ?? ») à une position donnée ou n'importe où.</summary>
    Pattern = 1,
}

/// <summary>Une entrée de la base de signatures.</summary>
public sealed record SignatureEntry
{
    public required string Id { get; init; }

    public required string ThreatName { get; init; }

    public ThreatCategory Category { get; init; } = ThreatCategory.Unknown;

    public ThreatSeverity Severity { get; init; } = ThreatSeverity.Medium;

    public SignatureKind Kind { get; init; }

    public string? Sha256 { get; init; }

    /// <summary>Octets en hexadécimal séparés par des espaces ; « ?? » = n'importe quel octet.</summary>
    public string? Pattern { get; init; }

    /// <summary>Position exacte attendue (null = recherche dans les <see cref="SignatureSet.MaxPatternScanBytes"/> premiers octets).</summary>
    public long? Offset { get; init; }

    /// <summary>Taille maximale du fichier pour que la signature s'applique (null = pas de limite).</summary>
    public long? MaxFileSize { get; init; }

    public string? Description { get; init; }
}

/// <summary>Empreinte connue comme saine (faux positif corrigé).</summary>
public sealed record KnownGoodEntry
{
    public required string Sha256 { get; init; }

    public required string Reason { get; init; }
}

/// <summary>Document JSON signé distribué par UPLINE DIGITAL.</summary>
public sealed record SignatureDatabaseDocument
{
    public const int CurrentFormat = 1;

    public int Format { get; init; }

    public required string Name { get; init; }

    public required string Version { get; init; }

    public DateTime PublishedAt { get; init; }

    /// <summary>Version minimale du moteur capable d'interpréter ce document.</summary>
    public required string MinEngineVersion { get; init; }

    public IReadOnlyList<SignatureEntry> Signatures { get; init; } = [];

    public IReadOnlyList<KnownGoodEntry> KnownGood { get; init; } = [];

    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
    };
}
