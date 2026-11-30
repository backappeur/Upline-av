using Upline.Security.Contracts.Modules;

namespace Upline.Security.Contracts.Protection;

/// <summary>Réponse du bouclier lorsqu'un comportement de rançongiciel est confirmé.</summary>
public enum RansomwareAction
{
    /// <summary>Le processus est suspendu puis arrêté (avec ses processus enfants), son exécutable est mis en quarantaine.</summary>
    Block = 0,

    /// <summary>Alerte et journalisation uniquement : aucun processus n'est arrêté.</summary>
    AlertOnly = 1,
}

/// <summary>Seuils de corrélation : nombre de fichiers touchés et score requis avant d'agir.</summary>
public enum RansomwareSensitivity
{
    /// <summary>Peu de faux positifs, réaction plus tardive.</summary>
    Permissive = 0,
    Balanced = 1,

    /// <summary>Réaction la plus rapide, risque de faux positifs plus élevé.</summary>
    Aggressive = 2,
}

/// <summary>Indicateurs comportementaux corrélés par processus.</summary>
public enum RansomwareIndicator
{
    /// <summary>Contenu d'un document remplacé par des données chiffrées (format détruit ou entropie maximale).</summary>
    EncryptedContent = 0,

    /// <summary>Document renommé vers une extension inconnue (ex. rapport.docx → rapport.docx.locked).</summary>
    ExtensionChanged = 1,

    /// <summary>Document supprimé (schéma « copie chiffrée puis suppression de l'original »).</summary>
    DocumentDeleted = 2,

    /// <summary>Création d'une note de rançon (README_DECRYPT, HOW_TO_RECOVER…).</summary>
    RansomNote = 3,

    /// <summary>Fichier leurre modifié, renommé ou supprimé : aucune application légitime n'y touche.</summary>
    DecoyTouched = 4,
}

/// <summary>Paramètres du bouclier anti-ransomware (modifiables par un administrateur).</summary>
public sealed record RansomwareSettingsDto(
    bool Enabled,
    RansomwareAction Action,
    RansomwareSensitivity Sensitivity,
    IReadOnlyList<string> ProtectedFolders,
    IReadOnlyList<string> TrustedApplications,
    bool DecoyFiles)
{
    public const int MaxFolders = 64;
    public const int MaxApplications = 128;
    public const int MaxPathLength = 1024;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!Enum.IsDefined(Action))
        {
            errors.Add("Action inconnue.");
        }

        if (!Enum.IsDefined(Sensitivity))
        {
            errors.Add("Sensibilité inconnue.");
        }

        var folders = ProtectedFolders ?? [];
        var apps = TrustedApplications ?? [];
        if (folders.Count > MaxFolders)
        {
            errors.Add($"{MaxFolders} dossiers protégés au maximum.");
        }

        if (apps.Count > MaxApplications)
        {
            errors.Add($"{MaxApplications} applications de confiance au maximum.");
        }

        if (Enabled && folders.Count == 0)
        {
            errors.Add("Indiquez au moins un dossier protégé.");
        }

        foreach (var folder in folders)
        {
            if (!IsValidPath(folder))
            {
                errors.Add($"Dossier invalide (chemin absolu attendu) : {folder}");
            }
            else if (IsDriveRoot(folder))
            {
                errors.Add($"Un lecteur entier ne peut pas être protégé, choisissez des dossiers : {folder}");
            }
        }

        foreach (var app in apps)
        {
            if (!IsValidPath(app) || !app.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                errors.Add($"Application invalide (chemin complet d'un fichier .exe attendu) : {app}");
            }
        }

        return errors;
    }

    /// <summary>Copie normalisée : chemins complets, sans séparateur final, sans doublons.</summary>
    public RansomwareSettingsDto Normalize() => this with
    {
        ProtectedFolders = Distinct((ProtectedFolders ?? []).Select(f => Path.TrimEndingDirectorySeparator(Path.GetFullPath(f.Trim())))),
        TrustedApplications = Distinct((TrustedApplications ?? []).Select(a => Path.GetFullPath(a.Trim()))),
    };

    private static List<string> Distinct(IEnumerable<string> values) =>
        values.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static bool IsValidPath(string? path) =>
        !string.IsNullOrWhiteSpace(path)
        && path.Length <= MaxPathLength
        && !path.Contains('\0', StringComparison.Ordinal)
        && path.IndexOfAny(Path.GetInvalidPathChars()) < 0
        && Path.IsPathFullyQualified(path.Trim());

    private static bool IsDriveRoot(string path)
    {
        var full = Path.GetFullPath(path.Trim());
        return string.Equals(Path.TrimEndingDirectorySeparator(full), Path.TrimEndingDirectorySeparator(Path.GetPathRoot(full) ?? string.Empty), StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Incident : processus dont le comportement a atteint le seuil de détection.</summary>
public sealed record RansomwareIncidentDto(
    Guid Id,
    DateTime DetectedAt,
    int ProcessId,
    string ProcessName,
    string? ProcessPath,
    double Score,
    int FilesAffected,
    IReadOnlyList<RansomwareIndicator> Indicators,
    IReadOnlyList<string> SampleFiles,
    RansomwareAction Action,
    bool ProcessStopped,
    bool ExecutableQuarantined,
    string Message);

/// <summary>Compteurs depuis le démarrage du service.</summary>
public sealed record RansomwareStatisticsDto(
    long EventsAnalyzed,
    long FilesInspected,
    int ProcessesBlocked,
    int Alerts,
    int DecoysInPlace,
    DateTime? MonitoringSince);

/// <summary>Vue d'ensemble pour la page Anti-ransomware.</summary>
/// <param name="MonitoringActive">Vrai uniquement si la surveillance noyau (ETW) fonctionne réellement.</param>
public sealed record RansomwareOverviewDto(
    ModuleStatus Status,
    bool MonitoringActive,
    string StatusMessage,
    RansomwareSettingsDto Settings,
    RansomwareStatisticsDto Statistics,
    IReadOnlyList<RansomwareIncidentDto> Incidents,
    IReadOnlyList<string> SuggestedFolders);

/// <summary>Bouclier anti-ransomware : dossiers protégés, détection des chiffrements massifs, blocage du processus responsable.</summary>
public interface IRansomwareShield
{
    Task<RansomwareOverviewDto> GetOverviewAsync(CancellationToken cancellationToken);

    Task<RansomwareSettingsDto> ConfigureAsync(RansomwareSettingsDto requested, string requestedBy, CancellationToken cancellationToken);
}
