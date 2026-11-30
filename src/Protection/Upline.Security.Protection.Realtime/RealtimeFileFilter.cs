using Upline.Security.Common;

namespace Upline.Security.Protection.Realtime;

/// <summary>
/// Choix des fichiers analysés en temps réel. Par défaut, seuls les types capables de porter du
/// code (exécutables, bibliothèques, scripts, documents à macros, raccourcis, archives et images
/// disque) sont analysés à la création ou à la modification : les fichiers de données (caches,
/// bases, médias) n'ont aucun effet tant qu'ils ne sont pas ouverts par un programme vulnérable.
/// Les exécutions sont toujours analysées, quel que soit le nom du fichier.
/// </summary>
public static class RealtimeFileFilter
{
    /// <summary>Extensions à risque, analysées même en mode « fichiers à risque ».</summary>
    public static IReadOnlySet<string> RiskyExtensions { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // Exécutables et bibliothèques Windows.
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".efi", ".msi", ".msp", ".msix", ".appx", ".appxbundle",
        // Scripts et interpréteurs.
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sct", ".py", ".pyw", ".jar", ".reg", ".inf",
        // Raccourcis et liens.
        ".lnk", ".url", ".scf",
        // Documents Office (macros VBA, y compris les anciens formats binaires).
        ".doc", ".docm", ".dot", ".dotm", ".xls", ".xlsm", ".xlsb", ".xlam", ".xla", ".xlt", ".xltm", ".ppt", ".pptm", ".potm", ".ppam", ".ppsm", ".rtf", ".one",
        // Conteneurs fréquemment utilisés pour livrer une charge.
        ".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".vhd", ".vhdx",
        ".pdf", ".chm", ".svg", ".html", ".htm", ".xll",
    };

    /// <summary>Indique si l'événement doit donner lieu à une analyse, selon le mode et les exclusions.</summary>
    public static bool ShouldAnalyze(string path, bool isExecution, RealtimeSettingsSnapshot settings, IReadOnlyList<string> protectedPaths)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(protectedPaths);

        foreach (var root in protectedPaths)
        {
            if (IsSameOrWithin(root, path))
            {
                return false;
            }
        }

        foreach (var excluded in settings.ExcludedPaths)
        {
            if (IsSameOrWithin(excluded, path))
            {
                return false;
            }
        }

        var extension = Path.GetExtension(path);
        if (extension.Length > 0 && settings.ExcludedExtensions.Any(e => string.Equals(NormalizeExtension(e), extension, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return isExecution || settings.Settings.ScanAllFiles || RiskyExtensions.Contains(extension);
    }

    private static string NormalizeExtension(string extension) => extension.StartsWith('.') ? extension : "." + extension;

    private static bool IsSameOrWithin(string root, string path)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        try
        {
            return string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)), Path.GetFullPath(path), comparison)
                || PathValidator.IsWithin(root, path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }
}
