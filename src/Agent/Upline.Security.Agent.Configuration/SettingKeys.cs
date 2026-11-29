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

    public static IReadOnlyDictionary<string, SettingDefinition> Definitions { get; } =
        new SettingDefinition[]
        {
            new(HealthCheckIntervalSeconds, "30", "Intervalle de vérification de santé des modules (secondes).", v => IntRange(v, 5, 3600)),
            new(ActivityLogRetentionDays, "90", "Durée de conservation du journal d'activité (jours).", v => IntRange(v, 7, 3650)),
            new(UpdatesAutomatic, "false", "Mises à jour automatiques (pipeline de mise à jour prévu, non actif).", Boolean),
            new(ScanAutoQuarantine, "true", "Mise en quarantaine automatique des détections confirmées (jamais des soupçons).", Boolean),
        }.ToDictionary(d => d.Key, StringComparer.Ordinal);

    private static string? IntRange(string value, int min, int max) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= min && n <= max
            ? null
            : $"Entier attendu entre {min} et {max}.";

    private static string? Boolean(string value) =>
        value is "true" or "false" ? null : "Valeur attendue : true ou false.";
}
