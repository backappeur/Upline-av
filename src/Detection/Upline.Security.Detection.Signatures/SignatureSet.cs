using System.Globalization;
using Upline.Security.Common;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Signatures;

/// <summary>Signature de motif compilée (octets + masque).</summary>
public sealed class CompiledPattern
{
    private CompiledPattern(SignatureEntry entry, byte[] bytes, bool[] mask)
    {
        Entry = entry;
        Bytes = bytes;
        Mask = mask;
    }

    public SignatureEntry Entry { get; }

    public byte[] Bytes { get; }

    /// <summary>true = l'octet doit correspondre ; false = joker.</summary>
    public bool[] Mask { get; }

    public int Length => Bytes.Length;

    public static CompiledPattern Compile(SignatureEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var tokens = (entry.Pattern ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < SignatureSet.MinPatternLength || tokens.Length > SignatureSet.MaxPatternLength)
        {
            throw new FormatException($"{entry.Id} : un motif doit compter entre {SignatureSet.MinPatternLength} et {SignatureSet.MaxPatternLength} octets.");
        }

        var bytes = new byte[tokens.Length];
        var mask = new bool[tokens.Length];
        var fixedBytes = 0;
        for (var i = 0; i < tokens.Length; i++)
        {
            if (tokens[i] == "??")
            {
                continue;
            }

            if (tokens[i].Length != 2 || !byte.TryParse(tokens[i], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out bytes[i]))
            {
                throw new FormatException($"{entry.Id} : octet invalide « {tokens[i]} ».");
            }

            mask[i] = true;
            fixedBytes++;
        }

        if (!mask[0] || !mask[^1] || fixedBytes < SignatureSet.MinPatternLength)
        {
            throw new FormatException($"{entry.Id} : un motif doit commencer et finir par un octet fixe et compter au moins {SignatureSet.MinPatternLength} octets fixes.");
        }

        return new CompiledPattern(entry, bytes, mask);
    }

    public bool MatchesAt(ReadOnlySpan<byte> data, int position)
    {
        if (position < 0 || position + Bytes.Length > data.Length)
        {
            return false;
        }

        for (var i = 0; i < Bytes.Length; i++)
        {
            if (Mask[i] && data[position + i] != Bytes[i])
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>Base de signatures validée, immuable, prête pour l'analyse.</summary>
public sealed class SignatureSet
{
    public const int MinPatternLength = 8;
    public const int MaxPatternLength = 4096;

    /// <summary>Volume maximal parcouru pour les motifs sans position fixe.</summary>
    public const int MaxPatternScanBytes = 32 * 1024 * 1024;

    private readonly Dictionary<string, SignatureEntry> _hashes;
    private readonly Dictionary<string, KnownGoodEntry> _knownGood;

    private SignatureSet(SignatureDatabaseDocument document, Dictionary<string, SignatureEntry> hashes, IReadOnlyList<CompiledPattern> patterns, Dictionary<string, KnownGoodEntry> knownGood, string sha256)
    {
        Document = document;
        _hashes = hashes;
        Patterns = patterns;
        _knownGood = knownGood;
        Sha256 = sha256;
    }

    public SignatureDatabaseDocument Document { get; }

    public string Version => Document.Version;

    public string Sha256 { get; }

    public int Count => _hashes.Count + Patterns.Count;

    public int HashCount => _hashes.Count;

    public IReadOnlyList<CompiledPattern> Patterns { get; }

    public int LongestPattern => Patterns.Count == 0 ? 0 : Patterns.Max(p => p.Length);

    public static readonly Version EngineVersion = new(2, 0, 0);

    /// <summary>Valide entièrement le document : toute incohérence le fait refuser en bloc.</summary>
    public static SignatureSet Build(SignatureDatabaseDocument document, string contentSha256)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (document.Format != SignatureDatabaseDocument.CurrentFormat)
        {
            throw new FormatException($"Format de base {document.Format} non pris en charge.");
        }

        if (!System.Version.TryParse(document.MinEngineVersion, out var minEngine) || minEngine > EngineVersion)
        {
            throw new FormatException($"La base {document.Version} exige le moteur {document.MinEngineVersion} (installé : {EngineVersion}).");
        }

        Guard.NotNullOrWhiteSpace(document.Version);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var hashes = new Dictionary<string, SignatureEntry>(StringComparer.Ordinal);
        var patterns = new List<CompiledPattern>();
        foreach (var entry in document.Signatures)
        {
            Guard.NotNullOrWhiteSpace(entry.Id);
            Guard.NotNullOrWhiteSpace(entry.ThreatName);
            if (!ids.Add(entry.Id))
            {
                throw new FormatException($"Identifiant de signature dupliqué : {entry.Id}.");
            }

            if (!Enum.IsDefined(entry.Category) || !Enum.IsDefined(entry.Severity) || !Enum.IsDefined(entry.Kind))
            {
                throw new FormatException($"{entry.Id} : catégorie, gravité ou type inconnu.");
            }

            switch (entry.Kind)
            {
                case SignatureKind.Sha256:
                    if (!Sha256Hash.TryNormalize(entry.Sha256, out var hash))
                    {
                        throw new FormatException($"{entry.Id} : empreinte SHA-256 invalide.");
                    }

                    hashes[hash] = entry with { Sha256 = hash };
                    break;
                case SignatureKind.Pattern:
                    if (entry.Offset is < 0)
                    {
                        throw new FormatException($"{entry.Id} : position négative.");
                    }

                    patterns.Add(CompiledPattern.Compile(entry));
                    break;
            }
        }

        var knownGood = new Dictionary<string, KnownGoodEntry>(StringComparer.Ordinal);
        foreach (var entry in document.KnownGood)
        {
            if (!Sha256Hash.TryNormalize(entry.Sha256, out var hash))
            {
                throw new FormatException("Empreinte de liste d'autorisation invalide.");
            }

            knownGood[hash] = entry with { Sha256 = hash };
        }

        return new SignatureSet(document, hashes, patterns, knownGood, contentSha256);
    }

    public bool TryMatchHash(string sha256, out SignatureEntry entry) => _hashes.TryGetValue(sha256, out entry!);

    public bool IsKnownGood(string sha256, out string reason)
    {
        if (_knownGood.TryGetValue(sha256, out var entry))
        {
            reason = entry.Reason;
            return true;
        }

        reason = string.Empty;
        return false;
    }
}
