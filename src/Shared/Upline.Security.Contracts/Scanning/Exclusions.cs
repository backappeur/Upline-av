using System.Diagnostics.CodeAnalysis;
using Upline.Security.Common;

namespace Upline.Security.Contracts.Scanning;

/// <summary>Nature d'une exclusion. Les valeurs sont persistées : ne jamais les renuméroter.</summary>
public enum ExclusionKind
{
    /// <summary>Dossier (et tout son contenu) ou fichier précis, chemin absolu local.</summary>
    Path = 0,

    /// <summary>Extension de fichier (ex. « .log »).</summary>
    Extension = 1,

    /// <summary>Réservé (exclusion par processus, protection en temps réel).</summary>
    Process = 2,

    /// <summary>Empreinte SHA-256 d'un fichier précis (faux positif connu).</summary>
    Sha256 = 3,
}

/// <summary>Portée d'une exclusion. Les valeurs sont persistées : ne jamais les renuméroter.</summary>
public enum ExclusionScope
{
    /// <summary>Toutes les protections (analyses et protection en temps réel).</summary>
    All = 0,

    /// <summary>Analyses à la demande et planifiées uniquement.</summary>
    Scan = 1,

    /// <summary>Protection en temps réel uniquement.</summary>
    Realtime = 2,
}

/// <summary>
/// Exclusions actives compilées pour une portée. Immuable et sûre entre threads : un module
/// (analyse, temps réel) l'obtient via <see cref="IExclusionProvider"/> et la consulte à chaque fichier.
/// </summary>
public sealed class ExclusionSet
{
    private readonly string[] _paths;
    private readonly HashSet<string> _extensions;
    private readonly HashSet<string> _hashes;

    public ExclusionSet(IEnumerable<string> paths, IEnumerable<string> extensions, IEnumerable<string> hashes)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(extensions);
        ArgumentNullException.ThrowIfNull(hashes);
        _paths = paths.Select(NormalizePath).Where(p => p.Length > 0).Distinct(PathComparer).ToArray();
        _extensions = new HashSet<string>(
            extensions.Select(e => ExclusionRules.TryNormalizeExtension(e, out var n, out _) ? n : string.Empty).Where(e => e.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _hashes = new HashSet<string>(
            hashes.Select(h => Sha256Hash.TryNormalize(h, out var n) ? n : string.Empty).Where(h => h.Length > 0),
            StringComparer.Ordinal);
    }

    public static ExclusionSet Empty { get; } = new([], [], []);

    public static StringComparer PathComparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    public IReadOnlyList<string> Paths => _paths;

    public IReadOnlyCollection<string> Extensions => _extensions;

    public IReadOnlyCollection<string> Hashes => _hashes;

    public bool IsEmpty => _paths.Length == 0 && _extensions.Count == 0 && _hashes.Count == 0;

    /// <summary>Vrai si le chemin est un dossier/fichier exclu, se trouve sous un dossier exclu, ou porte une extension exclue.</summary>
    public bool IsPathExcluded(string fullPath)
    {
        if (string.IsNullOrEmpty(fullPath))
        {
            return false;
        }

        if (_extensions.Count > 0 && _extensions.Contains(Path.GetExtension(fullPath)))
        {
            return true;
        }

        foreach (var p in _paths)
        {
            if (PathComparer.Equals(p, Path.TrimEndingDirectorySeparator(fullPath)) || PathValidator.IsWithin(p, fullPath))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Vrai si l'empreinte SHA-256 (quelle que soit la casse) est exclue.</summary>
    public bool IsHashExcluded(string? sha256) =>
        _hashes.Count > 0 && Sha256Hash.TryNormalize(sha256, out var normalized) && _hashes.Contains(normalized);

    private static string NormalizePath(string path)
    {
        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return string.Empty;
        }
    }
}

/// <summary>
/// Source unique des exclusions pour tous les modules. L'implémentation de l'agent lit la base,
/// met le résultat en cache et l'invalide à chaque modification (<see cref="Changed"/>).
/// </summary>
public interface IExclusionProvider
{
    /// <summary>Exclusions actives qui s'appliquent à <paramref name="scope"/> (les exclusions « Partout » sont incluses).</summary>
    ValueTask<ExclusionSet> GetAsync(ExclusionScope scope, CancellationToken cancellationToken);

    /// <summary>Levé après chaque ajout, suppression, activation ou désactivation.</summary>
    event EventHandler? Changed;
}

/// <summary>
/// Règles de validation des exclusions. Elles refusent ce qui reviendrait à désactiver la
/// protection : racine d'un lecteur, dossiers système, extensions exécutables.
/// </summary>
public static class ExclusionRules
{
    public const int MaxReasonLength = 200;
    public const int MaxExclusions = 500;

    /// <summary>Extensions de code exécutable ou de script : jamais excluables.</summary>
    public static IReadOnlySet<string> BlockedExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".msi", ".msp", ".msc",
        ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".jar", ".lnk", ".pif", ".reg", ".inf", ".application", ".appx", ".msix", ".iso", ".img", ".vhd", ".vhdx",
        ".docm", ".xlsm", ".pptm", ".dotm", ".xlam",
    };

    /// <summary>Valide et normalise une valeur selon sa nature. Retourne un message en français en cas de refus.</summary>
    public static bool TryNormalize(ExclusionKind kind, string? value, [NotNullWhen(true)] out string? normalized, [NotNullWhen(false)] out string? error) => kind switch
    {
        ExclusionKind.Path => TryNormalizePath(value, out normalized, out error),
        ExclusionKind.Extension => TryNormalizeExtension(value, out normalized, out error),
        ExclusionKind.Sha256 => TryNormalizeHash(value, out normalized, out error),
        _ => Fail("Ce type d'exclusion n'est pas pris en charge.", out normalized, out error),
    };

    public static bool TryNormalizePath(string? value, [NotNullWhen(true)] out string? normalized, [NotNullWhen(false)] out string? error)
    {
        normalized = null;
        if (!PathValidator.TryValidateClientPath(value?.Trim(), out var full, out error))
        {
            error ??= "Chemin invalide.";
            return false;
        }

        full = Path.TrimEndingDirectorySeparator(full!);
        var root = Path.GetPathRoot(full);
        if (root is not null && ExclusionSet.PathComparer.Equals(Path.TrimEndingDirectorySeparator(root), full))
        {
            return Fail("Exclure la racine d'un lecteur désactiverait la protection de tout le lecteur.", out normalized, out error);
        }

        foreach (var critical in CriticalFolders())
        {
            // Refuse un dossier système, le dossier Windows entier ou l'un de leurs parents.
            var isParentOrSame = ExclusionSet.PathComparer.Equals(critical, full) || PathValidator.IsWithin(full, critical);
            if (isParentOrSame)
            {
                return Fail($"Ce dossier contient un emplacement système protégé ({critical}) et ne peut pas être exclu.", out normalized, out error);
            }
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length > 0 && PathValidator.IsWithin(windows, full))
        {
            return Fail("Les dossiers de Windows ne peuvent pas être exclus.", out normalized, out error);
        }

        normalized = full;
        error = null;
        return true;
    }

    public static bool TryNormalizeExtension(string? value, [NotNullWhen(true)] out string? normalized, [NotNullWhen(false)] out string? error)
    {
        var v = (value ?? string.Empty).Trim();
        if (v.StartsWith("*.", StringComparison.Ordinal))
        {
            v = v[1..];
        }

        if (!v.StartsWith('.'))
        {
            v = "." + v;
        }

        v = v.ToLowerInvariant();
        if (v.Length is < 2 or > 17 || !v.AsSpan(1).ContainsOnlyAllowed())
        {
            return Fail("Extension invalide : lettres, chiffres, « - » ou « _ », 16 caractères au plus (ex. .log).", out normalized, out error);
        }

        if (BlockedExtensions.Contains(v))
        {
            return Fail($"L'extension {v} correspond à du code exécutable ou à un script : elle ne peut pas être exclue.", out normalized, out error);
        }

        normalized = v;
        error = null;
        return true;
    }

    public static bool TryNormalizeHash(string? value, [NotNullWhen(true)] out string? normalized, [NotNullWhen(false)] out string? error)
    {
        if (Sha256Hash.TryNormalize(value, out normalized))
        {
            error = null;
            return true;
        }

        return Fail("Empreinte invalide : 64 caractères hexadécimaux (SHA-256) attendus.", out normalized, out error);
    }

    private static bool ContainsOnlyAllowed(this ReadOnlySpan<char> s)
    {
        foreach (var c in s)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_')
            {
                return false;
            }
        }

        return true;
    }

    private static IEnumerable<string> CriticalFolders()
    {
        Environment.SpecialFolder[] folders =
        [
            Environment.SpecialFolder.Windows, Environment.SpecialFolder.System, Environment.SpecialFolder.SystemX86,
            Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData,
            Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup,
        ];
        foreach (var folder in folders)
        {
            var path = Environment.GetFolderPath(folder);
            if (path.Length > 0)
            {
                yield return Path.TrimEndingDirectorySeparator(path);
            }
        }

        // Dossier commun des profils (C:\Users) : l'exclure masquerait tous les comptes.
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (profile.Length > 0 && Path.GetDirectoryName(profile) is { Length: > 0 } users && Path.GetPathRoot(users) != users)
        {
            yield return Path.TrimEndingDirectorySeparator(users);
        }
    }

    private static bool Fail(string message, out string? normalized, out string? error)
    {
        normalized = null;
        error = message;
        return false;
    }
}
