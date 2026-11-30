using System.Text.RegularExpressions;
using Upline.Security.Contracts.Protection;

namespace Upline.Security.Protection.Ransomware;

/// <summary>Comportement de rançongiciel confirmé pour un processus.</summary>
public sealed record RansomwareDetection(
    int ProcessId,
    double Score,
    int FilesAffected,
    IReadOnlyList<RansomwareIndicator> Indicators,
    IReadOnlyList<string> SampleFiles,
    string Reason);

/// <summary>Seuils associés à une sensibilité.</summary>
public sealed record RansomwareThresholds(int MinFiles, double MinScore)
{
    public static RansomwareThresholds For(RansomwareSensitivity sensitivity) => sensitivity switch
    {
        RansomwareSensitivity.Aggressive => new(4, 10),
        RansomwareSensitivity.Permissive => new(15, 40),
        _ => new(8, 20),
    };
}

/// <summary>
/// Corrélation comportementale par processus, sur une fenêtre glissante de 60 secondes.
/// Un processus n'est déclaré malveillant que si, dans la fenêtre, il a touché au moins N fichiers
/// distincts des dossiers protégés avec un score suffisant ET au moins un indicateur fort
/// (contenu chiffré ou extension remplacée). Des suppressions seules (vider un dossier) ou des
/// écritures normales ne déclenchent jamais de blocage. Toucher un fichier leurre suffit.
/// Classe non thread-safe : appelée par la boucle de traitement unique du bouclier.
/// </summary>
public sealed partial class RansomwareBehaviorAnalyzer(RansomwareThresholds thresholds, Func<string, bool> isDecoy, TimeSpan? window = null)
{
    public const double EncryptedWeight = 3;
    public const double ExtensionWeight = 2;
    public const double DeleteWeight = 1;
    public const double NoteWeight = 4;

    private static readonly HashSet<string> SaveTemporaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".temp", ".bak", ".old", ".wbk", ".$$$", ".crdownload", ".partial", ".part", ".download", ".swp", ".~tmp",
    };

    private readonly TimeSpan _window = window ?? TimeSpan.FromSeconds(60);
    private readonly Dictionary<int, ProcessTrack> _tracks = [];

    public RansomwareThresholds Thresholds { get; set; } = thresholds;

    public int TrackedProcesses => _tracks.Count;

    /// <summary>Intègre un événement ; <paramref name="content"/> est le résultat d'inspection du fichier concerné (écriture ou renommage).</summary>
    public RansomwareDetection? Observe(FileActivityEvent activity, ContentVerdict? content = null)
    {
        ArgumentNullException.ThrowIfNull(activity);
        if (!_tracks.TryGetValue(activity.ProcessId, out var track))
        {
            track = new ProcessTrack();
            _tracks[activity.ProcessId] = track;
        }

        if (track.Reported)
        {
            return null;
        }

        track.Prune(activity.Timestamp - _window);

        if (isDecoy(activity.Path) || (activity.NewPath is not null && isDecoy(activity.NewPath)))
        {
            track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.DecoyTouched, 100);
            return Report(activity.ProcessId, track, $"Fichier leurre {Verb(activity.Kind)} : {activity.Path}");
        }

        switch (activity.Kind)
        {
            case FileActivityKind.Written when content?.State == ContentState.Encrypted:
                track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.EncryptedContent, EncryptedWeight);
                break;
            case FileActivityKind.Renamed when activity.NewPath is not null && IsSuspiciousRename(activity.Path, activity.NewPath):
                track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.ExtensionChanged, ExtensionWeight);
                if (content?.State == ContentState.Encrypted)
                {
                    track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.EncryptedContent, EncryptedWeight);
                }

                break;
            case FileActivityKind.Deleted when ContentInspector.IsKnownExtension(Path.GetExtension(activity.Path)):
                track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.DocumentDeleted, DeleteWeight);
                break;
            case FileActivityKind.Created or FileActivityKind.Written when IsRansomNote(activity.Path) && track.Notes.Add(Path.GetDirectoryName(activity.Path) ?? string.Empty):
                if (track.Notes.Count <= 3)
                {
                    track.Add(activity.Timestamp, activity.Path, RansomwareIndicator.RansomNote, NoteWeight);
                }

                break;
            default:
                return null;
        }

        var files = track.DistinctFiles();
        var score = track.Score();
        var strong = track.Has(RansomwareIndicator.EncryptedContent) || track.Has(RansomwareIndicator.ExtensionChanged);
        return strong && files >= Thresholds.MinFiles && score >= Thresholds.MinScore
            ? Report(activity.ProcessId, track, $"{files} fichiers protégés altérés en moins de {_window.TotalSeconds:0} s (score {score:0}).")
            : null;
    }

    /// <summary>Libère l'état d'un processus terminé ou approuvé.</summary>
    public void Forget(int processId) => _tracks.Remove(processId);

    /// <summary>Supprime les processus inactifs depuis plus d'une fenêtre.</summary>
    public void Sweep(DateTime now)
    {
        foreach (var (pid, track) in _tracks.ToList())
        {
            track.Prune(now - _window);
            if (track.IsEmpty && !track.Reported)
            {
                _tracks.Remove(pid);
            }
            else if (track.Reported && now - track.ReportedAt > TimeSpan.FromMinutes(10))
            {
                _tracks.Remove(pid);
            }
        }
    }

    /// <summary>Renommage d'un document vers une extension inconnue ou ajoutée (rapport.docx → rapport.docx.k3y).</summary>
    public static bool IsSuspiciousRename(string oldPath, string newPath)
    {
        var oldExt = Path.GetExtension(oldPath);
        var newExt = Path.GetExtension(newPath);
        var newName = Path.GetFileName(newPath);
        if (string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase) || newExt.Length == 0)
        {
            return false;
        }

        // Enregistrements des suites bureautiques : fichiers temporaires ~WRL0001.tmp, sauvegardes .bak.
        if (newName.StartsWith('~') || SaveTemporaryExtensions.Contains(newExt) || ContentInspector.IsKnownExtension(newExt))
        {
            return false;
        }

        return oldExt.Length > 0;
    }

    public static bool IsRansomNote(string path) => RansomNotePattern().IsMatch(Path.GetFileName(path));

    [GeneratedRegex(@"^[^\\/]*(decrypt|recover|restore|ransom|unlock|crypt|d[ée]chiffr|r[ée]cup[ée]r)[^\\/]*\.(txt|html?|hta|rtf|url)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 100)]
    private static partial Regex RansomNotePattern();

    private static string Verb(FileActivityKind kind) => kind switch
    {
        FileActivityKind.Renamed => "renommé",
        FileActivityKind.Deleted => "supprimé",
        _ => "modifié",
    };

    private static RansomwareDetection Report(int processId, ProcessTrack track, string reason)
    {
        track.Reported = true;
        track.ReportedAt = DateTime.UtcNow;
        return new RansomwareDetection(processId, track.Score(), track.DistinctFiles(), track.Indicators(), track.Samples(10), reason);
    }

    private sealed class ProcessTrack
    {
        private readonly List<(DateTime At, string File, RansomwareIndicator Indicator, double Weight)> _entries = [];

        public HashSet<string> Notes { get; } = new(StringComparer.OrdinalIgnoreCase);

        public bool Reported { get; set; }

        public DateTime ReportedAt { get; set; }

        public bool IsEmpty => _entries.Count == 0;

        public void Add(DateTime at, string file, RansomwareIndicator indicator, double weight) => _entries.Add((at, file, indicator, weight));

        public void Prune(DateTime before) => _entries.RemoveAll(e => e.At < before);

        public bool Has(RansomwareIndicator indicator) => _entries.Exists(e => e.Indicator == indicator);

        public int DistinctFiles() => _entries.Select(e => e.File).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        /// <summary>Un fichier ne compte qu'une fois par indicateur.</summary>
        public double Score() => _entries.DistinctBy(e => (e.File.ToUpperInvariant(), e.Indicator)).Sum(e => e.Weight);

        public List<RansomwareIndicator> Indicators() => _entries.Select(e => e.Indicator).Distinct().Order().ToList();

        public List<string> Samples(int max) => _entries.Select(e => e.File).Distinct(StringComparer.OrdinalIgnoreCase).Take(max).ToList();
    }
}
