namespace Upline.Security.Protection.Ransomware;

public enum ContentState
{
    /// <summary>Impossible de conclure (fichier absent, verrouillé, trop petit).</summary>
    Unknown = 0,

    /// <summary>Contenu cohérent avec son extension.</summary>
    Plain = 1,

    /// <summary>Contenu typique d'un chiffrement : en-tête du format détruit ou entropie quasi maximale.</summary>
    Encrypted = 2,
}

/// <summary>Résultat d'inspection d'un fichier après écriture.</summary>
public sealed record ContentVerdict(ContentState State, double Entropy, string Reason);

/// <summary>
/// Inspecte le début d'un fichier modifié pour reconnaître un contenu chiffré : un document dont la
/// signature de format (PDF, Office, images…) a disparu au profit de données aléatoires, un fichier
/// texte devenu binaire, ou un fichier d'extension inconnue à l'entropie quasi maximale (≥ 7,9 bits/octet).
/// Lecture bornée (64 Kio), partage complet, jamais d'écriture.
/// </summary>
public static class ContentInspector
{
    public const int SampleSize = 64 * 1024;

    private static readonly Dictionary<string, byte[][]> Magic = new(StringComparer.OrdinalIgnoreCase)
    {
        [".pdf"] = [[0x25, 0x50, 0x44, 0x46]],
        [".docx"] = [Zip], [".xlsx"] = [Zip], [".pptx"] = [Zip], [".docm"] = [Zip], [".xlsm"] = [Zip],
        [".odt"] = [Zip], [".ods"] = [Zip], [".odp"] = [Zip], [".zip"] = [Zip], [".epub"] = [Zip],
        [".doc"] = [Ole], [".xls"] = [Ole], [".ppt"] = [Ole], [".msg"] = [Ole],
        [".png"] = [[0x89, 0x50, 0x4E, 0x47]],
        [".jpg"] = [[0xFF, 0xD8, 0xFF]], [".jpeg"] = [[0xFF, 0xD8, 0xFF]],
        [".gif"] = [[0x47, 0x49, 0x46, 0x38]],
        [".bmp"] = [[0x42, 0x4D]],
        [".tif"] = [[0x49, 0x49, 0x2A, 0x00], [0x4D, 0x4D, 0x00, 0x2A]], [".tiff"] = [[0x49, 0x49, 0x2A, 0x00], [0x4D, 0x4D, 0x00, 0x2A]],
        [".psd"] = [[0x38, 0x42, 0x50, 0x53]],
        [".rar"] = [[0x52, 0x61, 0x72, 0x21]],
        [".7z"] = [[0x37, 0x7A, 0xBC, 0xAF]],
        [".rtf"] = [[0x7B, 0x5C, 0x72, 0x74, 0x66]],
        [".sqlite"] = [[0x53, 0x51, 0x4C, 0x69, 0x74, 0x65]],
    };

    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".csv", ".md", ".xml", ".json", ".html", ".htm", ".log", ".ini", ".cfg", ".yml", ".yaml",
        ".sql", ".ps1", ".py", ".js", ".ts", ".cs", ".c", ".cpp", ".h", ".java", ".css", ".svg", ".tex", ".bat",
    };

    private static byte[] Zip => [0x50, 0x4B, 0x03, 0x04];

    private static byte[] Ole => [0xD0, 0xCF, 0x11, 0xE0];

    /// <summary>Extensions dont le format est reconnu (signature ou texte) : un renommage vers elles est jugé normal.</summary>
    public static bool IsKnownExtension(string extension) =>
        Magic.ContainsKey(extension) || TextExtensions.Contains(extension) || CommonExtensions.Contains(extension);

    private static readonly HashSet<string> CommonExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac", ".heic", ".webp", ".odg", ".pages", ".numbers", ".key",
        ".one", ".pst", ".ost", ".eml", ".vsdx", ".dwg", ".ai", ".indd", ".exe", ".dll", ".msi", ".lnk", ".url", ".iso",
    };

    public static ContentVerdict Inspect(string path)
    {
        byte[] buffer;
        int read;
        try
        {
            using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.SequentialScan,
            });
            buffer = new byte[SampleSize];
            read = stream.ReadAtLeast(buffer, SampleSize, throwOnEndOfStream: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new ContentVerdict(ContentState.Unknown, 0, "Lecture impossible : " + ex.GetType().Name);
        }

        return Classify(Path.GetExtension(path), buffer.AsSpan(0, read));
    }

    public static ContentVerdict Classify(string extension, ReadOnlySpan<byte> sample)
    {
        if (sample.Length < 256)
        {
            return new ContentVerdict(ContentState.Unknown, 0, "Échantillon trop petit.");
        }

        var entropy = Entropy(sample);
        if (Magic.TryGetValue(extension, out var signatures))
        {
            foreach (var signature in signatures)
            {
                if (sample.StartsWith(signature))
                {
                    return new ContentVerdict(ContentState.Plain, entropy, "Signature de format intacte.");
                }
            }

            return entropy >= 7.0
                ? new ContentVerdict(ContentState.Encrypted, entropy, $"Signature {extension} détruite, données aléatoires ({entropy:0.00} bits/octet).")
                : new ContentVerdict(ContentState.Unknown, entropy, "Signature absente mais contenu peu aléatoire.");
        }

        if (TextExtensions.Contains(extension))
        {
            return entropy >= 6.5 && BinaryRatio(sample) > 0.05
                ? new ContentVerdict(ContentState.Encrypted, entropy, $"Fichier texte devenu binaire aléatoire ({entropy:0.00} bits/octet).")
                : new ContentVerdict(ContentState.Plain, entropy, "Texte lisible.");
        }

        return sample.Length >= 4096 && entropy >= 7.9
            ? new ContentVerdict(ContentState.Encrypted, entropy, $"Entropie quasi maximale ({entropy:0.00} bits/octet) pour une extension inconnue.")
            : new ContentVerdict(ContentState.Plain, entropy, "Contenu non aléatoire.");
    }

    /// <summary>Entropie de Shannon en bits par octet (0 à 8).</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        double length = data.Length;
        foreach (var count in counts)
        {
            if (count > 0)
            {
                var p = count / length;
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

    private static double BinaryRatio(ReadOnlySpan<byte> sample)
    {
        var binary = 0;
        foreach (var b in sample)
        {
            if (b < 0x09 || (b > 0x0D && b < 0x20) || b == 0x7F)
            {
                binary++;
            }
        }

        return binary / (double)sample.Length;
    }
}
