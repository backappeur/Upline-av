namespace Upline.Security.Contracts.Updates;

public enum UpdateType
{
    Agent = 0,
    Engine = 1,
    Signatures = 2,
    YaraRules = 3,
}

public enum UpdateStatus
{
    Available = 0,
    Downloading = 1,
    Verifying = 2,
    Installing = 3,
    Completed = 4,
    Failed = 5,
    RolledBack = 6,
}

/// <summary>Étapes du pipeline obligatoire de mise à jour (§24), dans l'ordre d'exécution.</summary>
public enum UpdatePipelineStep
{
    Availability = 0,
    Download = 1,
    Manifest = 2,
    Signature = 3,
    Hash = 4,
    Compatibility = 5,
    Installation = 6,
    Health = 7,
    Validation = 8,
    Rollback = 9,
}

/// <summary>Mise à jour proposée par la source configurée.</summary>
/// <param name="IsSupported">Faux pour les types que cette version ne sait pas installer (agent, moteurs) : jamais appliqués.</param>
public sealed record UpdateInfo(
    Guid Id,
    UpdateType Type,
    string Version,
    DateTime PublishedAt,
    long SizeBytes,
    string? CurrentVersion = null,
    bool IsSupported = true,
    string? Notes = null);

public sealed record UpdateState(
    string AgentVersion,
    string? SignaturesVersion,
    string? YaraRulesVersion,
    DateTime? LastCheckAt,
    DateTime? LastSuccessfulUpdateAt);

public sealed record UpdateStepResult(UpdatePipelineStep Step, bool Succeeded, string Details);

public sealed record UpdateResult(Guid UpdateId, UpdateStatus Status, string Message, IReadOnlyList<UpdateStepResult>? Steps = null)
{
    public bool Succeeded => Status == UpdateStatus.Completed;
}

/// <summary>Résultat d'une recherche de mises à jour.</summary>
public sealed record UpdateCheckResult(DateTime CheckedAt, string Source, IReadOnlyList<UpdateInfo> Available, string Message, bool Succeeded = true);

/// <summary>Paramètres du système de mise à jour (modifiables par un administrateur).</summary>
/// <param name="Source">Dossier local ou réseau, ou adresse https:// ; vide = aucune source configurée.</param>
public sealed record UpdateSettingsDto(string Source, bool Automatic, int CheckIntervalHours)
{
    public const int MinIntervalHours = 1;
    public const int MaxIntervalHours = 168;
    public const int MaxSourceLength = 1024;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        var source = Source ?? string.Empty;
        if (source.Length > MaxSourceLength)
        {
            errors.Add($"Source trop longue ({MaxSourceLength} caractères maximum).");
        }
        else if (source.Length > 0 && UpdateSourceKind.Of(source) == UpdateSourceKind.Invalid)
        {
            errors.Add("Source invalide : indiquez un dossier (chemin absolu) ou une adresse https://.");
        }

        if (CheckIntervalHours is < MinIntervalHours or > MaxIntervalHours)
        {
            errors.Add($"Intervalle attendu entre {MinIntervalHours} et {MaxIntervalHours} heures.");
        }

        if (Automatic && source.Length == 0)
        {
            errors.Add("Les mises à jour automatiques nécessitent une source configurée.");
        }

        return errors;
    }
}

public static class UpdateSourceKind
{
    public const string None = "none";
    public const string Folder = "folder";
    public const string Https = "https";
    public const string Invalid = "invalid";

    /// <summary>Seuls les dossiers absolus et HTTPS sont acceptés (jamais HTTP en clair).</summary>
    public static string Of(string? source)
    {
        if (string.IsNullOrWhiteSpace(source))
        {
            return None;
        }

        if (source.Contains('\0', StringComparison.Ordinal))
        {
            return Invalid;
        }

        if (Uri.TryCreate(source, UriKind.Absolute, out var uri) && !uri.IsFile && !uri.IsUnc)
        {
            return uri.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment)
                ? Https
                : Invalid;
        }

        return Path.IsPathFullyQualified(source) ? Folder : Invalid;
    }
}

public sealed record UpdateHistoryItemDto(
    Guid Id,
    UpdateType Type,
    string? FromVersion,
    string ToVersion,
    UpdateStatus Status,
    DateTime StartedAt,
    DateTime? CompletedAt,
    string? Message);

/// <summary>Vue d'ensemble pour la page Mises à jour.</summary>
public sealed record UpdateOverviewDto(
    UpdateState State,
    UpdateSettingsDto Settings,
    IReadOnlyList<UpdateInfo> Available,
    IReadOnlyList<UpdateHistoryItemDto> History,
    bool IsBusy,
    string? LastMessage,
    DateTime? NextAutomaticCheckAt);

/// <summary>Notification UpdateCompleted.</summary>
public sealed record UpdateCompletedEvent(Guid UpdateId, UpdateType Type, string? FromVersion, string ToVersion, UpdateStatus Status, string Message);

/// <summary>
/// Pipeline de mise à jour authentifié : disponibilité, téléchargement, manifeste, signature,
/// SHA-256, compatibilité, installation contrôlée, vérification de santé, validation, rollback.
/// </summary>
public interface IUpdateService
{
    Task<UpdateState> GetStateAsync(CancellationToken cancellationToken);

    Task<UpdateOverviewDto> GetOverviewAsync(CancellationToken cancellationToken);

    Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken);

    Task<UpdateResult> ApplyAsync(Guid updateId, string requestedBy, CancellationToken cancellationToken);

    Task<UpdateSettingsDto> ConfigureAsync(UpdateSettingsDto requested, string requestedBy, CancellationToken cancellationToken);
}
