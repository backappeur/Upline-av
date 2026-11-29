namespace Upline.Security.Common;

/// <summary>
/// Protection contre les manipulations de chemins (traversée, chemins relatifs,
/// périphériques Win32, caractères de contrôle). Toute entrée provenant d'un client
/// doit passer par ce validateur avant usage.
/// </summary>
public static class PathValidator
{
    public const int MaxPathLength = 4096;

    private static readonly string[] ReservedDeviceNames =
    [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    /// <summary>Valide qu'un chemin fourni par un client est absolu, local et sans ambiguïté.</summary>
    public static bool TryValidateClientPath(string? path, out string? fullPath, out string? error)
    {
        fullPath = null;
        error = null;

        if (string.IsNullOrWhiteSpace(path))
        {
            error = "Chemin vide.";
            return false;
        }

        if (path.Length > MaxPathLength)
        {
            error = "Chemin trop long.";
            return false;
        }

        foreach (var c in path)
        {
            if (char.IsControl(c))
            {
                error = "Le chemin contient des caractères de contrôle.";
                return false;
            }
        }

        // Préfixes de périphériques et chemins UNC : refusés (\\?\, \\.\, \\server\share).
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
        {
            error = "Les chemins réseau et de périphériques ne sont pas autorisés.";
            return false;
        }

        if (!Path.IsPathFullyQualified(path))
        {
            error = "Le chemin doit être absolu.";
            return false;
        }

        var segments = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (segment is "." or "..")
            {
                error = "Les segments '.' et '..' ne sont pas autorisés.";
                return false;
            }

            var baseName = segment.Split('.')[0].TrimEnd(' ');
            if (ReservedDeviceNames.Contains(baseName, StringComparer.OrdinalIgnoreCase))
            {
                error = "Nom de périphérique réservé.";
                return false;
            }
        }

        // Flux de données alternatifs NTFS (fichier.txt:flux) : seul le ':' de la lettre de lecteur est admis.
        if (OperatingSystem.IsWindows() && path.IndexOf(':', 2) >= 0)
        {
            error = "Les flux de données alternatifs ne sont pas autorisés.";
            return false;
        }

        fullPath = Path.GetFullPath(path);
        return true;
    }

    /// <summary>Vérifie qu'un chemin reste confiné dans un répertoire racine.</summary>
    public static bool IsWithin(string rootDirectory, string candidatePath)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory)) + Path.DirectorySeparatorChar;
        var candidate = Path.GetFullPath(candidatePath);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return candidate.StartsWith(root, comparison);
    }
}
