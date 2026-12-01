using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Platform;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Contracts.Updates;

namespace Upline.Security.Contracts.Management;

/// <summary>
/// Protocole agent ↔ console d'administration (HTTPS, JSON). Version 1.
/// L'agent initie toujours la connexion : la console n'ouvre jamais de connexion vers un poste.
/// </summary>
public static class ManagementProtocol
{
    public const int CurrentVersion = 1;
    public const string EnrollPath = "/api/agent/v1/enroll";
    public const string ReportPath = "/api/agent/v1/report";
    public const string CommandResultPathPrefix = "/api/agent/v1/commands/";

    /// <summary>En-tête portant l'identifiant du poste ; le secret est envoyé en <c>Authorization: Bearer</c>.</summary>
    public const string DeviceIdHeader = "X-Upline-Device";

    public const int MinHeartbeatSeconds = 15;
    public const int MaxHeartbeatSeconds = 3600;
    public const int DefaultHeartbeatSeconds = 60;
    public const int MaxReportThreats = 50;
    public const int MaxReportQuarantineItems = 100;
    public const int MaxMessageLength = 2000;
    public const int MaxRequestBytes = 512 * 1024;
}

/// <summary>
/// Commandes que la console peut demander à un poste. Liste fermée : chacune correspond à une
/// opération locale existante de l'agent, exécutée par le même dispatcher, avec le même contrôle
/// et la même trace d'audit que depuis l'interface locale. Aucune exécution de script ou de programme.
/// </summary>
public static class ManagementCommands
{
    public const string QuickScan = "scan.quick";
    public const string FullScan = "scan.full";
    public const string CancelScan = "scan.cancel";
    public const string CheckUpdates = "updates.check";
    public const string InstallUpdates = "updates.install";
    public const string QuarantineRestore = "quarantine.restore";
    public const string QuarantineDelete = "quarantine.delete";

    public static IReadOnlyList<string> All { get; } =
        [QuickScan, FullScan, CancelScan, CheckUpdates, InstallUpdates, QuarantineRestore, QuarantineDelete];

    /// <summary>Commandes qui exigent un élément de quarantaine en paramètre.</summary>
    public static bool RequiresQuarantineItem(string command) =>
        command is QuarantineRestore or QuarantineDelete;

    public static bool IsKnown(string? command) => command is not null && All.Contains(command, StringComparer.Ordinal);
}

public enum ManagementCommandStatus
{
    Pending = 0,
    Sent = 1,
    Succeeded = 2,
    Failed = 3,
    Expired = 4,
    Cancelled = 5,
}

public enum PolicyDirectiveOutcome
{
    Applied = 0,
    Failed = 1,

    /// <summary>La version de l'agent ne prend pas en charge ce réglage (il n'est pas appliqué).</summary>
    NotSupported = 2,
}

// ---------------------------------------------------------------- inscription

/// <param name="EnrollmentToken">Jeton d'inscription créé par un administrateur de la console.</param>
/// <param name="DeviceId">Identifiant stable du poste, généré localement.</param>
public sealed record EnrollRequest(
    int ProtocolVersion,
    string EnrollmentToken,
    Guid DeviceId,
    string MachineName,
    string AgentVersion,
    string? OsDescription)
{
    public const int MaxTokenLength = 128;
    public const int MaxNameLength = 255;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (ProtocolVersion != ManagementProtocol.CurrentVersion)
        {
            errors.Add("Version de protocole non prise en charge.");
        }

        if (string.IsNullOrWhiteSpace(EnrollmentToken) || EnrollmentToken.Length > MaxTokenLength)
        {
            errors.Add("Jeton d'inscription invalide.");
        }

        if (DeviceId == Guid.Empty)
        {
            errors.Add("Identifiant de poste manquant.");
        }

        if (string.IsNullOrWhiteSpace(MachineName) || MachineName.Length > MaxNameLength)
        {
            errors.Add("Nom de machine invalide.");
        }

        if (string.IsNullOrWhiteSpace(AgentVersion) || AgentVersion.Length > 64)
        {
            errors.Add("Version d'agent invalide.");
        }

        if (OsDescription is { Length: > MaxNameLength })
        {
            errors.Add("Description du système trop longue.");
        }

        return errors;
    }
}

/// <param name="DeviceSecret">Secret propre au poste (256 bits), renvoyé une seule fois. La console n'en garde que l'empreinte.</param>
public sealed record EnrollResponse(Guid DeviceId, string DeviceSecret, string ConsoleName, int HeartbeatSeconds);

// ---------------------------------------------------------------- rapport périodique

/// <summary>État complet du poste, construit à partir des opérations locales de lecture de l'agent.</summary>
public sealed record DeviceReport(
    int ProtocolVersion,
    DateTime ReportedAt,
    string AgentVersion,
    string ReleaseName,
    string Edition,
    DateTime AgentStartedAt,
    PlatformInfo Platform,
    ProtectionLevel ProtectionLevel,
    IReadOnlyList<ProtectionComponentState> Components,
    IReadOnlyList<ModuleHealthDto> Modules,
    DetectionContentDto? DetectionContent,
    LastScanSummary? LastScan,
    ScanProgress? ActiveScan,
    int ThreatsTotal,
    IReadOnlyList<ThreatSummaryDto> RecentThreats,
    int QuarantineCount,
    IReadOnlyList<QuarantineItem> Quarantine,
    IReadOnlyList<ScheduledScanDto> Schedules,
    UpdateSettingsDto? UpdateSettings,
    IReadOnlyList<string> SupportedCommands,
    IReadOnlyList<string> SupportedPolicySettings,
    PolicyApplicationReport? Policy);

/// <summary>Résultat de l'application de la dernière politique reçue.</summary>
public sealed record PolicyApplicationReport(Guid PolicyId, int Revision, DateTime AppliedAt, IReadOnlyList<PolicyDirectiveResult> Directives);

public sealed record PolicyDirectiveResult(string Setting, PolicyDirectiveOutcome Outcome, string? Message);

/// <summary>Réponse de la console au rapport : fréquence, politique (si elle a changé) et commandes en attente.</summary>
public sealed record ReportResponse(
    int HeartbeatSeconds,
    DevicePolicy? Policy,
    IReadOnlyList<ManagementCommand> Commands,
    bool Revoked = false);

/// <summary>
/// Politique de sécurité affectée au poste par son groupe. Chaque directive vise un réglage connu ;
/// l'agent n'applique que ceux qu'il prend en charge et le signale pour les autres.
/// </summary>
public sealed record DevicePolicy(Guid PolicyId, string Name, int Revision, IReadOnlyList<PolicyDirective> Directives);

/// <param name="Setting">Nom du réglage (voir <see cref="PolicySettings"/>).</param>
/// <param name="PayloadJson">Valeur, au format de l'opération locale correspondante.</param>
public sealed record PolicyDirective(string Setting, string PayloadJson);

/// <summary>Réglages qu'une politique peut imposer, chacun relié à une opération locale d'administration.</summary>
public static class PolicySettings
{
    /// <summary><see cref="ScheduledScanUpdateRequest"/> appliqué à la planification principale du poste.</summary>
    public const string ScheduledScan = "schedule.scan";

    /// <summary><see cref="UpdateSettingsDto"/>.</summary>
    public const string Updates = "updates.settings";

    public static IReadOnlyList<string> All { get; } = [ScheduledScan, Updates];
}

/// <summary>Commande transmise à un poste.</summary>
/// <param name="QuarantineItemId">Pour les commandes de quarantaine uniquement.</param>
public sealed record ManagementCommand(Guid CommandId, string Command, DateTime IssuedAt, DateTime ExpiresAt, Guid? QuarantineItemId = null);

public sealed record CommandResultRequest(bool Success, string? ErrorCode, string? Message, DateTime CompletedAt)
{
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (ErrorCode is { Length: > 64 })
        {
            errors.Add("Code d'erreur trop long.");
        }

        if (Message is { Length: > ManagementProtocol.MaxMessageLength })
        {
            errors.Add("Message trop long.");
        }

        return errors;
    }
}

// ---------------------------------------------------------------- état local (management.get)

public enum ManagementConnectionState
{
    /// <summary>Aucune console configurée : le poste est administré localement.</summary>
    NotConfigured = 0,
    Enrolling = 1,
    Connected = 2,
    Unreachable = 3,
    Rejected = 4,
}

/// <summary>Statut de la gestion centralisée vu par l'interface locale.</summary>
public sealed record ManagementStatusDto(
    ManagementConnectionState State,
    string? ServerUrl,
    string? ConsoleName,
    Guid? DeviceId,
    DateTime? LastContactAt,
    string? PolicyName,
    int? PolicyRevision,
    string? LastError);

// ---------------------------------------------------------------- valeurs des directives

/// <summary>Valeur de <see cref="PolicySettings.ScheduledScan"/> (heure locale du poste, HH:mm).</summary>
public sealed record ScheduledScanPolicy(ScheduleFrequency Frequency, DayOfWeek? Day, string Time, bool IsEnabled, ScanType ScanType)
{
    public IReadOnlyList<string> Validate() =>
        new ScheduledScanUpdateRequest(Guid.Empty, Frequency, Day, Time, IsEnabled, ScanType).Validate();
}

/// <summary>Valeur de <see cref="PolicySettings.Updates"/>. <c>Source</c> null conserve la source configurée sur le poste.</summary>
public sealed record UpdatePolicy(bool Automatic, int CheckIntervalHours, string? Source)
{
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (CheckIntervalHours is < UpdateSettingsDto.MinIntervalHours or > UpdateSettingsDto.MaxIntervalHours)
        {
            errors.Add($"Intervalle attendu entre {UpdateSettingsDto.MinIntervalHours} et {UpdateSettingsDto.MaxIntervalHours} heures.");
        }

        if (Source is not null)
        {
            errors.AddRange(new UpdateSettingsDto(Source, false, UpdateSettingsDto.MinIntervalHours).Validate());
        }

        return errors;
    }
}

/// <summary>
/// Sérialisation du protocole de gestion : identique au pipe local (énumérations en texte, profondeur
/// bornée) mais tolérante aux champs inconnus, pour qu'une console plus récente reste compatible
/// avec des agents plus anciens et inversement.
/// </summary>
public static class ManagementJson
{
    public static System.Text.Json.JsonSerializerOptions Options { get; } = Create();

    private static System.Text.Json.JsonSerializerOptions Create()
    {
        var options = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)
        {
            MaxDepth = 32,
            AllowTrailingCommas = false,
            ReadCommentHandling = System.Text.Json.JsonCommentHandling.Disallow,
        };
        options.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(allowIntegerValues: false));
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }

    public static string Serialize<T>(T value) => System.Text.Json.JsonSerializer.Serialize(value, Options);

    public static T? Deserialize<T>(string json) => System.Text.Json.JsonSerializer.Deserialize<T>(json, Options);
}
