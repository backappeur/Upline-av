using System.Globalization;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Scoring;

/// <summary>
/// Corrélation centralisée des résultats des moteurs.
/// Règles, dans l'ordre :
/// 1. Empreinte connue comme saine (faux positif corrigé) → Clean, avec la raison.
/// 2. Au moins un moteur « Detected » → Detected. Les moteurs qui nomment la même menace sont
///    regroupés (pas de double comptage) ; la confiance est la plus forte des preuves.
/// 3. Un moteur requis en erreur → Error ; un moteur requis non concluant ou absent → Inconclusive.
///    Un fichier n'est jamais déclaré propre si les moteurs requis n'ont pas terminé.
/// 4. Indices « Suspicious » de moteurs distincts combinés : 1 − Π(1 − cᵢ) ≥ seuil → Suspicious.
/// 5. Sinon → Clean.
/// </summary>
public sealed class DetectionScorer(IClock clock) : IDetectionScorer, ISecurityModule
{
    public const string Id = "detection.scoring";
    public const double SuspiciousThreshold = 0.5;

    /// <summary>Moteurs indispensables à un verdict « Clean ».</summary>
    public static IReadOnlyList<string> RequiredEngines { get; } = ["detection.sha256", "detection.signatures"];

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Detection;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, "Corrélation des moteurs opérationnelle."));

    public FileVerdict Score(string filePath, string sha256, long fileSize, IReadOnlyList<EngineVerdict> results, string? knownGoodReason, DateTime analyzedAt)
    {
        ArgumentNullException.ThrowIfNull(results);
        var reasons = new List<string>();

        if (knownGoodReason is not null)
        {
            reasons.Add($"Fichier connu comme sain : {knownGoodReason}");
            return Verdict(DetectionStatus.Clean, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, reasons);
        }

        var detected = results.Where(r => r.Result.Status == DetectionStatus.Detected).ToList();
        if (detected.Count > 0)
        {
            var groups = detected
                .GroupBy(r => NormalizeName(r.Result.ThreatName!), StringComparer.Ordinal)
                .Select(g => new
                {
                    Name = g.OrderByDescending(r => r.Result.ConfidenceScore).First().Result.ThreatName!,
                    Confidence = g.Max(r => r.Result.ConfidenceScore),
                    Severity = g.Max(r => r.Result.Severity),
                    Category = g.Select(r => r.Result.ThreatCategory).FirstOrDefault(c => c != ThreatCategory.Unknown),
                    Engines = g.Select(r => r.EngineId).Distinct().ToList(),
                })
                .OrderByDescending(g => g.Severity)
                .ThenByDescending(g => g.Confidence)
                .ToList();

            var main = groups[0];
            reasons.Add($"{main.Name} confirmé par {main.Engines.Count} moteur(s) : {string.Join(", ", main.Engines)}.");
            reasons.AddRange(detected.Select(r => $"[{r.EngineId}] {r.Result.Explanation}"));
            if (groups.Count > 1)
            {
                reasons.Add($"Autres menaces nommées : {string.Join(", ", groups.Skip(1).Select(g => g.Name))}.");
            }

            return Verdict(DetectionStatus.Detected, main.Name, main.Category, main.Severity, main.Confidence, reasons);
        }

        var failed = new List<string>();
        var incomplete = new List<string>();
        foreach (var required in RequiredEngines)
        {
            var result = results.FirstOrDefault(r => r.EngineId == required);
            if (result is null)
            {
                incomplete.Add($"{required} (absent)");
            }
            else if (result.Result.Status == DetectionStatus.Error)
            {
                failed.Add($"{required} : {result.Result.Explanation}");
            }
            else if (result.Result.Status == DetectionStatus.Inconclusive)
            {
                incomplete.Add($"{required} : {result.Result.Explanation}");
            }
        }

        var suspicious = results.Where(r => r.Result.Status == DetectionStatus.Suspicious).ToList();
        if (suspicious.Count > 0)
        {
            // Un seul indice par moteur : la confiance la plus forte de chaque moteur.
            var perEngine = suspicious.GroupBy(r => r.EngineId).Select(g => g.OrderByDescending(r => r.Result.ConfidenceScore).First()).ToList();
            var combined = 1 - perEngine.Aggregate(1d, (rest, r) => rest * (1 - Math.Clamp(r.Result.ConfidenceScore, 0, 0.95)));
            if (combined >= SuspiciousThreshold)
            {
                var main = perEngine.OrderByDescending(r => r.Result.Severity).ThenByDescending(r => r.Result.ConfidenceScore).First();
                reasons.Add($"Indices concordants de {perEngine.Count} moteur(s), score {combined.ToString("0.00", CultureInfo.InvariantCulture)} : ce n'est pas une preuve.");
                reasons.AddRange(perEngine.Select(r => $"[{r.EngineId}] {r.Result.Explanation}"));
                AddIncompleteReasons(reasons, failed, incomplete);
                return Verdict(DetectionStatus.Suspicious, main.Result.ThreatName, main.Result.ThreatCategory, perEngine.Max(r => r.Result.Severity), Math.Round(combined, 3), reasons);
            }

            reasons.Add($"Indices faibles (score {combined.ToString("0.00", CultureInfo.InvariantCulture)} sous le seuil {SuspiciousThreshold.ToString("0.00", CultureInfo.InvariantCulture)}).");
        }

        if (failed.Count > 0)
        {
            AddIncompleteReasons(reasons, failed, incomplete);
            return Verdict(DetectionStatus.Error, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, reasons);
        }

        if (incomplete.Count > 0)
        {
            AddIncompleteReasons(reasons, failed, incomplete);
            return Verdict(DetectionStatus.Inconclusive, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, reasons);
        }

        reasons.Add($"Aucune détection par {results.Count(r => r.Result.Status == DetectionStatus.Clean)} moteur(s) ayant terminé leur analyse.");
        foreach (var optional in results.Where(r => !r.IsRequired && r.Result.Status is DetectionStatus.Error or DetectionStatus.Inconclusive))
        {
            reasons.Add($"Moteur complémentaire non concluant [{optional.EngineId}] : {optional.Result.Explanation}");
        }

        return Verdict(DetectionStatus.Clean, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, reasons);

        FileVerdict Verdict(DetectionStatus status, string? name, ThreatCategory category, ThreatSeverity severity, double confidence, List<string> why) =>
            new(filePath, sha256, fileSize, status, name, category, severity, confidence, why, results, Guard.Utc(analyzedAt));
    }

    private static void AddIncompleteReasons(List<string> reasons, List<string> failed, List<string> incomplete)
    {
        reasons.AddRange(failed.Select(f => $"Moteur requis en erreur : {f}"));
        reasons.AddRange(incomplete.Select(i => $"Moteur requis non concluant : {i}"));
    }

    /// <summary>Regroupe les variantes de nom d'une même menace (casse, séparateurs).</summary>
    public static string NormalizeName(string name) =>
        new string(name.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();
}
