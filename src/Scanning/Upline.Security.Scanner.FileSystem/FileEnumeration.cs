using System.Diagnostics;
using System.Runtime.Versioning;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Scanning;

namespace Upline.Security.Scanner.FileSystem;

/// <summary>Exclusions appliquées pendant le parcours (chemins absolus et extensions).</summary>
public sealed class ScanExclusions
{
    private readonly List<string> _paths;
    private readonly HashSet<string> _extensions;

    public ScanExclusions(IEnumerable<string> paths, IEnumerable<string> extensions)
    {
        _paths = paths.Select(Normalize).Where(p => p.Length > 0).Distinct(PathComparer).ToList();
        _extensions = new HashSet<string>(extensions.Select(e => e.StartsWith('.') ? e : "." + e), StringComparer.OrdinalIgnoreCase);
    }

    public static ScanExclusions None { get; } = new([], []);

    public static StringComparer PathComparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    public IReadOnlyList<string> Paths => _paths;

    public bool IsExcluded(string fullPath) =>
        _paths.Any(p => PathValidator.IsWithin(p, fullPath) || PathComparer.Equals(p, fullPath)) ||
        _extensions.Contains(Path.GetExtension(fullPath));

    private static string Normalize(string path)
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

/// <summary>Élément produit par le parcours : un fichier à analyser ou un emplacement illisible.</summary>
public readonly record struct EnumeratedEntry(string Path, string? Error)
{
    public bool IsError => Error is not null;
}

/// <summary>
/// Parcours défensif du système de fichiers : ne suit jamais les points de jonction ni les liens
/// symboliques (pas de boucle), ignore les fichiers « à la demande » (OneDrive) pour ne pas
/// déclencher de téléchargement, et signale les dossiers inaccessibles au lieu d'échouer.
/// </summary>
public static class FileEnumerator
{
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
    private const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;

    /// <param name="reportMissingRoots">
    /// Signale une racine absente comme une erreur (cibles demandées explicitement par l'utilisateur).
    /// Les emplacements de l'analyse rapide qui n'existent pas sur ce poste sont simplement ignorés.
    /// </param>
    public static IEnumerable<EnumeratedEntry> Enumerate(IEnumerable<string> roots, ScanExclusions exclusions, int maxDepth, CancellationToken cancellationToken, bool reportMissingRoots = false)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(exclusions);
        var seen = new HashSet<string>(ScanExclusions.PathComparer);
        foreach (var root in roots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryGetFullPath(root, out var full, out var invalid))
            {
                yield return new EnumeratedEntry(root, invalid);
                continue;
            }

            if (exclusions.IsExcluded(full))
            {
                continue;
            }

            if (File.Exists(full))
            {
                if (seen.Add(full) && !IsCloudPlaceholder(full))
                {
                    yield return new EnumeratedEntry(full, null);
                }

                continue;
            }

            if (!Directory.Exists(full))
            {
                if (reportMissingRoots)
                {
                    yield return new EnumeratedEntry(full, "Cible introuvable ou inaccessible.");
                }

                continue;
            }

            foreach (var entry in Walk(full, exclusions, maxDepth, seen, cancellationToken))
            {
                yield return entry;
            }
        }
    }

    private static IEnumerable<EnumeratedEntry> Walk(string root, ScanExclusions exclusions, int maxDepth, HashSet<string> seen, CancellationToken cancellationToken)
    {
        var pending = new Stack<(string Path, int Depth)>();
        pending.Push((root, 0));
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = false,
            AttributesToSkip = 0,
            ReturnSpecialDirectories = false,
        };

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (directory, depth) = pending.Pop();
            List<FileSystemInfo> children;
            string? error = null;
            try
            {
                children = new DirectoryInfo(directory).EnumerateFileSystemInfos("*", options).ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                children = [];
                error = ex is UnauthorizedAccessException ? "Accès refusé." : ex.Message;
            }

            if (error is not null)
            {
                yield return new EnumeratedEntry(directory, error);
                continue;
            }

            foreach (var child in children)
            {
                var attributes = SafeAttributes(child);
                if (attributes is null || (attributes.Value & FileAttributes.ReparsePoint) != 0 || exclusions.IsExcluded(child.FullName))
                {
                    continue;
                }

                if ((attributes.Value & FileAttributes.Directory) != 0)
                {
                    if (depth < maxDepth)
                    {
                        pending.Push((child.FullName, depth + 1));
                    }

                    continue;
                }

                if ((attributes.Value & (FileAttributes.Offline | RecallOnDataAccess | RecallOnOpen)) != 0)
                {
                    continue;
                }

                if (seen.Add(child.FullName))
                {
                    yield return new EnumeratedEntry(child.FullName, null);
                }
            }
        }
    }

    private static bool TryGetFullPath(string path, out string full, out string? error)
    {
        try
        {
            full = Path.GetFullPath(path);
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            full = path;
            error = ex.Message;
            return false;
        }
    }

    private static FileAttributes? SafeAttributes(FileSystemInfo info)
    {
        try
        {
            return info.Attributes;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool IsCloudPlaceholder(string path)
    {
        try
        {
            return (File.GetAttributes(path) & (FileAttributes.Offline | RecallOnDataAccess | RecallOnOpen)) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}

/// <summary>Plan d'analyse : racines à parcourir et profondeur maximale.</summary>
public sealed record ScanPlan(IReadOnlyList<string> Roots, int MaxDepth, string Description);

/// <summary>Traduit un type d'analyse en emplacements concrets.</summary>
public static class ScanPlanner
{
    public const int UnlimitedDepth = 256;

    public static ScanPlan Plan(ScanType type, IReadOnlyList<string>? targets)
    {
        return type switch
        {
            ScanType.Quick => new ScanPlan(QuickScanLocations(), 4, "Emplacements les plus exposés : démarrage automatique, processus en cours, téléchargements, bureau et dossiers temporaires."),
            ScanType.Full => new ScanPlan(FixedDrives(), UnlimitedDepth, "Tous les disques locaux."),
            ScanType.Custom or ScanType.RemovableDrive => new ScanPlan(targets ?? [], UnlimitedDepth, "Emplacements choisis."),
            ScanType.SingleFile => new ScanPlan(targets ?? [], 0, "Fichier choisi."),
            _ => throw new ArgumentOutOfRangeException(nameof(type), type, null),
        };
    }

    public static IReadOnlyList<string> FixedDrives() =>
        DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Fixed && SafeIsReady(d))
            .Select(d => d.RootDirectory.FullName)
            .ToList();

    public static IReadOnlyList<string> QuickScanLocations()
    {
        var locations = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            AddWindowsLocations(locations);
        }
        else
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            locations.Add(Path.GetTempPath());
            locations.Add(Path.Combine(home, "Downloads"));
            locations.Add(Path.Combine(home, "Desktop"));
        }

        locations.AddRange(RunningProcessImages());
        return locations.Where(l => !string.IsNullOrWhiteSpace(l)).Distinct(ScanExclusions.PathComparer).ToList();
    }

    [SupportedOSPlatform("windows")]
    private static void AddWindowsLocations(List<string> locations)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        locations.Add(Path.Combine(programData, @"Microsoft\Windows\Start Menu\Programs\StartUp"));
        locations.Add(Path.Combine(windows, "Temp"));

        // Le service s'exécute en SYSTEM : on couvre les dossiers exposés de chaque profil.
        var usersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)) ?? @"C:\Users\Public";
        usersRoot = Path.GetDirectoryName(usersRoot) ?? @"C:\Users";
        IEnumerable<string> profiles;
        try
        {
            profiles = Directory.EnumerateDirectories(usersRoot).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            profiles = [];
        }

        foreach (var profile in profiles)
        {
            locations.Add(Path.Combine(profile, "Downloads"));
            locations.Add(Path.Combine(profile, "Desktop"));
            locations.Add(Path.Combine(profile, @"AppData\Local\Temp"));
            locations.Add(Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }

        locations.AddRange(AutorunEntries());
    }

    /// <summary>Exécutables déclarés dans les clés Run / RunOnce (machine et utilisateurs chargés).</summary>
    [SupportedOSPlatform("windows")]
    private static List<string> AutorunEntries()
    {
        var paths = new List<string>();
        string[] keys = [@"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"];
        var hives = new List<Microsoft.Win32.RegistryKey> { Microsoft.Win32.Registry.LocalMachine };
        try
        {
            foreach (var sid in Microsoft.Win32.Registry.Users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !s.EndsWith("_Classes", StringComparison.Ordinal)))
            {
                if (Microsoft.Win32.Registry.Users.OpenSubKey(sid) is { } hive)
                {
                    hives.Add(hive);
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
        }

        foreach (var hive in hives)
        {
            foreach (var key in keys)
            {
                try
                {
                    using var run = hive.OpenSubKey(key);
                    if (run is null)
                    {
                        continue;
                    }

                    foreach (var name in run.GetValueNames())
                    {
                        if (run.GetValue(name) is string command && ExtractExecutable(Environment.ExpandEnvironmentVariables(command)) is { } exe)
                        {
                            paths.Add(exe);
                        }
                    }
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
                {
                }
            }
        }

        return paths;
    }

    /// <summary>Extrait le chemin de l'exécutable d'une ligne de commande (guillemets ou premier « .exe »).</summary>
    public static string? ExtractExecutable(string commandLine)
    {
        var line = commandLine.Trim();
        if (line.StartsWith('"'))
        {
            var end = line.IndexOf('"', 1);
            return end > 1 ? line[1..end] : null;
        }

        var exe = line.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exe > 0 ? line[..(exe + 4)] : line.Split(' ')[0];
    }

    private static List<string> RunningProcessImages()
    {
        var images = new List<string>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.MainModule?.FileName is { } file)
                    {
                        images.Add(file);
                    }
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException or UnauthorizedAccessException)
                {
                    // Processus protégé ou terminé entre-temps.
                }
            }
        }

        return images;
    }

    private static bool SafeIsReady(DriveInfo drive)
    {
        try
        {
            return drive.IsReady;
        }
        catch (IOException)
        {
            return false;
        }
    }
}

/// <summary>Module de parcours du système de fichiers.</summary>
public sealed class FileSystemEnumeratorModule(IClock clock) : ISecurityModule
{
    public const string Id = "scanner.filesystem";

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Scanning;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var drives = ScanPlanner.FixedDrives();
        return Task.FromResult(drives.Count > 0
            ? new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, $"{drives.Count} disque(s) local(aux) accessible(s).")
            : new ModuleHealth(Id, Version, ModuleStatus.Degraded, clock.UtcNow, "Aucun disque local accessible."));
    }
}
