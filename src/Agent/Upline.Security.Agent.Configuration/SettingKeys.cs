using System.Globalization;
using Upline.Security.Contracts.Configuration;

namespace Upline.Security.Agent.Configuration;

/// <summary>Catalogue fermé des paramètres persistés dans la table AppSettings.</summary>
public static class SettingKeys
{
    public const string HealthCheckIntervalSeconds = "agent.healthCheckIntervalSeconds";
    public const string ActivityLogRetentionDays = "logging.activityRetentionDays";
    public const string UpdatesAutomatic = "updates.automatic";
    public const string ScanAutoQuarantine = "scan.autoQuarantine";
    public const string UpdatesSource = "updates.source";
    public const string UpdatesCheckIntervalHours = "updates.checkIntervalHours";
    public const string UpdatesLastCheckAt = "updates.lastCheckAt";

    public static IReadOnlyDictionary<string, SettingDefinition> Definitions { get; } =
        new SettingDefinition[]
        {
            new(HealthCheckIntervalSeconds, "30", "Intervalle de vérification de santé des modules (secondes).", v => IntRange(v, 5, 3600)),
            new(ActivityLogRetentionDays, "90", "Durée de conservation du journal d'activité (jours).", v => IntRange(v, 7, 3650)),
            new(UpdatesAutomatic, "false", "Installation automatique des mises à jour de signatures et de règles YARA vérifiées.", Boolean),
            new(UpdatesSource, string.Empty, "Source des mises à jour : dossier (chemin absolu) ou adresse https:// ; vide = aucune.", UpdateSource),
            new(UpdatesCheckIntervalHours, "6", "Intervalle de recherche automatique des mises à jour (heures).", v => IntRange(v, 1, 168)),
            new(UpdatesLastCheckAt, string.Empty, "Date de la dernière recherche de mises à jour (UTC, interne).", Timestamp),
            new(ScanAutoQuarantine, "true", "Mise en quarantaine automatique des détections confirmées (jamais des soupçons).", Boolean),
        }.ToDictionary(d => d.Key, StringComparer.Ordinal);

    private static string? IntRange(string value, int min, int max) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= min && n <= max
            ? null
            : $"Entier attendu entre {min} et {max}.";

    private static string? UpdateSource(string value) =>
        value.Length == 0 || (value.Length <= Contracts.Updates.UpdateSettingsDto.MaxSourceLength && Contracts.Updates.UpdateSourceKind.Of(value) is Contracts.Updates.UpdateSourceKind.Folder or Contracts.Updates.UpdateSourceKind.Https)
            ? null
            : "Dossier (chemin absolu) ou adresse https:// attendu.";

    private static string? Timestamp(string value) =>
        value.Length == 0 || DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out _)
            ? null
            : "Date ISO 8601 attendue.";

    private static string? Boolean(string value) =>
        value is "true" or "false" ? null : "Valeur attendue : true ou false.";
}
