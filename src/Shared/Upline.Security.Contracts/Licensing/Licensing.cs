namespace Upline.Security.Contracts.Licensing;

/// <summary>Éditions commerciales d'UPLINE SECURITY. <see cref="Free"/> correspond à l'absence de licence.</summary>
public enum LicenseEdition
{
    Free = 0,
    Home = 1,
    Business = 2,
    Server = 3,
    Enterprise = 4,
}

/// <summary>Fonctionnalités soumises à licence (ou incluses dans toutes les éditions).</summary>
public enum LicenseFeature
{
    OnDemandScan = 0,
    Quarantine = 1,
    SignatureUpdates = 2,
    ScheduledScans = 3,
    RealtimeProtection = 4,
    RansomwareShield = 5,
    RemovableDrives = 6,
    ServerOperatingSystem = 7,
    CentralManagement = 8,
    OnPremiseConsole = 9,
}

/// <summary>État de la licence du poste, recalculé en permanence par le service.</summary>
public enum LicenseState
{
    /// <summary>Aucune licence ni essai : édition gratuite.</summary>
    Unlicensed = 0,

    /// <summary>Essai en cours.</summary>
    Trial = 1,

    /// <summary>Essai terminé, aucune licence : édition gratuite.</summary>
    TrialExpired = 2,

    /// <summary>Licence valide.</summary>
    Active = 3,

    /// <summary>Licence valide arrivant à échéance (30 jours ou moins).</summary>
    ExpiringSoon = 4,

    /// <summary>Licence échue, fonctionnalités conservées pendant la période de grâce.</summary>
    GracePeriod = 5,

    /// <summary>Licence échue après la période de grâce : édition gratuite.</summary>
    Expired = 6,

    /// <summary>Licence installée mais inutilisable sur ce poste (autre machine, Windows Server, signature…).</summary>
    Invalid = 7,
}

/// <summary>Raison pour laquelle une clé est refusée ou n'est pas effective.</summary>
public enum LicenseProblem
{
    None = 0,
    Malformed = 1,
    UnsupportedFormat = 2,
    UnknownKey = 3,
    InvalidSignature = 4,
    InvalidClaims = 5,
    NotYetValid = 6,
    Expired = 7,
    WrongMachine = 8,
    EditionNotAllowedOnServer = 9,
}

/// <summary>Description d'une édition : fonctionnalités incluses et usage prévu.</summary>
public sealed record EditionDefinition(LicenseEdition Edition, string Name, IReadOnlySet<LicenseFeature> Features, bool AllowsServer, bool IsCommercial);

/// <summary>Définition d'une fonctionnalité : version où elle est réellement disponible, ou version prévue.</summary>
public sealed record FeatureDefinition(LicenseFeature Feature, string? PlannedRelease);

/// <summary>
/// Catalogue fermé des éditions et des fonctionnalités. Il est partagé par le service (contrôle)
/// et par l'interface (tableau comparatif) : une seule source de vérité.
/// </summary>
public static class EditionCatalog
{
    public const int TrialDays = 30;
    public const int ExpiringSoonDays = 30;
    public const int GraceDays = 14;

    /// <summary>Édition accordée pendant l'essai (Server sur Windows Server).</summary>
    public const LicenseEdition TrialEdition = LicenseEdition.Business;

    private static readonly LicenseFeature[] FreeFeatures =
        [LicenseFeature.OnDemandScan, LicenseFeature.Quarantine, LicenseFeature.SignatureUpdates];

    private static readonly LicenseFeature[] HomeFeatures =
        [.. FreeFeatures, LicenseFeature.ScheduledScans, LicenseFeature.RealtimeProtection, LicenseFeature.RansomwareShield, LicenseFeature.RemovableDrives];

    private static readonly LicenseFeature[] BusinessFeatures = [.. HomeFeatures, LicenseFeature.CentralManagement];

    private static readonly LicenseFeature[] ServerFeatures = [.. BusinessFeatures, LicenseFeature.ServerOperatingSystem];

    private static readonly LicenseFeature[] EnterpriseFeatures = [.. ServerFeatures, LicenseFeature.OnPremiseConsole];

    public static IReadOnlyList<EditionDefinition> Editions { get; } =
    [
        new(LicenseEdition.Free, "FREE", FreeFeatures.ToHashSet(), AllowsServer: true, IsCommercial: false),
        new(LicenseEdition.Home, "HOME", HomeFeatures.ToHashSet(), AllowsServer: false, IsCommercial: true),
        new(LicenseEdition.Business, "BUSINESS", BusinessFeatures.ToHashSet(), AllowsServer: false, IsCommercial: true),
        new(LicenseEdition.Server, "SERVER", ServerFeatures.ToHashSet(), AllowsServer: true, IsCommercial: true),
        new(LicenseEdition.Enterprise, "ENTERPRISE", EnterpriseFeatures.ToHashSet(), AllowsServer: true, IsCommercial: true),
    ];

    /// <summary>
    /// Fonctionnalités dans l'ordre d'affichage. Une fonctionnalité dont le module n'existe pas encore
    /// porte sa version prévue : l'interface ne la présente jamais comme disponible.
    /// </summary>
    public static IReadOnlyList<FeatureDefinition> Features { get; } =
    [
        new(LicenseFeature.OnDemandScan, null),
        new(LicenseFeature.Quarantine, null),
        new(LicenseFeature.SignatureUpdates, null),
        new(LicenseFeature.ScheduledScans, null),
        new(LicenseFeature.RealtimeProtection, "V3.0"),
        new(LicenseFeature.RansomwareShield, "V3.0"),
        new(LicenseFeature.RemovableDrives, "V4.0"),
        new(LicenseFeature.ServerOperatingSystem, null),
        new(LicenseFeature.CentralManagement, "V5.0"),
        new(LicenseFeature.OnPremiseConsole, "V6.0"),
    ];

    /// <summary>Modules de l'agent soumis à licence (identifiant de module → fonctionnalité).</summary>
    public static IReadOnlyDictionary<string, LicenseFeature> ModuleFeatures { get; } = new Dictionary<string, LicenseFeature>(StringComparer.Ordinal)
    {
        ["scanner.scheduler"] = LicenseFeature.ScheduledScans,
        ["protection.realtime"] = LicenseFeature.RealtimeProtection,
        ["protection.ransomware"] = LicenseFeature.RansomwareShield,
        ["protection.removable"] = LicenseFeature.RemovableDrives,
    };

    /// <summary>
    /// Opérations IPC qui modifient une fonctionnalité soumise à licence. Les opérations de lecture
    /// restent toujours accessibles. Les noms des versions suivantes sont déclarés d'avance.
    /// </summary>
    public static IReadOnlyDictionary<string, LicenseFeature> OperationFeatures { get; } = new Dictionary<string, LicenseFeature>(StringComparer.Ordinal)
    {
        ["schedule.update"] = LicenseFeature.ScheduledScans,
        ["realtime.configure"] = LicenseFeature.RealtimeProtection,
        ["ransomware.configure"] = LicenseFeature.RansomwareShield,
    };

    public static EditionDefinition Get(LicenseEdition edition) =>
        Editions.FirstOrDefault(e => e.Edition == edition) ?? Editions[0];

    public static string NameOf(LicenseEdition edition) => Get(edition).Name;

    public static bool Includes(LicenseEdition edition, LicenseFeature feature) => Get(edition).Features.Contains(feature);

    /// <summary>Plus petite édition commerciale qui inclut la fonctionnalité.</summary>
    public static LicenseEdition MinimumEditionFor(LicenseFeature feature) =>
        Editions.Where(e => e.Features.Contains(feature)).Select(e => e.Edition).DefaultIfEmpty(LicenseEdition.Enterprise).Min();

    /// <summary>Nom français d'une fonctionnalité (messages du service ; l'interface utilise ses traductions).</summary>
    public static string DescribeFr(LicenseFeature feature) => feature switch
    {
        LicenseFeature.OnDemandScan => "Analyse à la demande",
        LicenseFeature.Quarantine => "Quarantaine chiffrée",
        LicenseFeature.SignatureUpdates => "Mises à jour des signatures",
        LicenseFeature.ScheduledScans => "Analyses planifiées",
        LicenseFeature.RealtimeProtection => "Protection en temps réel",
        LicenseFeature.RansomwareShield => "Protection anti-ransomware",
        LicenseFeature.RemovableDrives => "Analyse automatique des supports amovibles",
        LicenseFeature.ServerOperatingSystem => "Windows Server",
        LicenseFeature.CentralManagement => "Gestion centralisée",
        LicenseFeature.OnPremiseConsole => "Console sur site",
        _ => feature.ToString(),
    };

    public static string? PlannedReleaseOf(LicenseFeature feature) =>
        Features.FirstOrDefault(f => f.Feature == feature)?.PlannedRelease;
}

/// <summary>État complet de la licence renvoyé par <c>license.get</c> et inclus dans <c>health.get</c>.</summary>
public sealed record LicenseStatusDto(
    LicenseState State,
    LicenseEdition Edition,
    LicenseEdition EffectiveEdition,
    IReadOnlyList<LicenseFeature> Features,
    string? LicenseId,
    string? Customer,
    int Seats,
    DateTime? IssuedAt,
    DateTime? ExpiresAt,
    DateTime? GraceEndsAt,
    int? DaysRemaining,
    bool TrialAvailable,
    DateTime? TrialEndsAt,
    string MachineId,
    bool IsMachineBound,
    bool IsServerOs,
    LicenseProblem Problem,
    string Message,
    DateTime CheckedAt)
{
    public bool HasLicense => LicenseId is not null;

    public bool Allows(LicenseFeature feature) => Features.Contains(feature);
}

/// <summary>Demande d'activation : la clé de licence telle que fournie par UPLINE DIGITAL.</summary>
public sealed record LicenseActivateRequest(string Key)
{
    public const int MaxKeyLength = 8192;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Key))
        {
            errors.Add("La clé de licence est vide.");
        }
        else if (Key.Length > MaxKeyLength)
        {
            errors.Add("La clé de licence est trop longue.");
        }

        return errors;
    }
}

/// <summary>Résultat d'une activation, d'un retrait ou d'un démarrage d'essai.</summary>
public sealed record LicenseActionResult(bool Succeeded, LicenseProblem Problem, string Message, LicenseStatusDto Status);

/// <summary>Licence du poste : vérification, activation, essai et contrôle des fonctionnalités.</summary>
public interface ILicenseService
{
    /// <summary>Incrémenté à chaque changement de l'ensemble des fonctionnalités effectives.</summary>
    long Generation { get; }

    LicenseStatusDto GetStatus();

    bool IsEnabled(LicenseFeature feature);

    Task<LicenseActionResult> ActivateAsync(string key, string actor, CancellationToken cancellationToken);

    Task<LicenseActionResult> DeactivateAsync(string actor, CancellationToken cancellationToken);

    Task<LicenseActionResult> StartTrialAsync(string actor, CancellationToken cancellationToken);
}
