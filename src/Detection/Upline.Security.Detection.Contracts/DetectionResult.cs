using Upline.Security.Common;

namespace Upline.Security.Detection.Contracts;

/// <summary>Résultat normalisé produit par un moteur de détection.</summary>
public sealed record DetectionResult
{
    public DetectionResult(
        string engineId,
        DetectionStatus status,
        double confidenceScore,
        ThreatSeverity severity,
        string explanation,
        DateTime analyzedAt,
        string? threatName = null,
        ThreatCategory threatCategory = ThreatCategory.Unknown)
    {
        EngineId = Guard.NotNullOrWhiteSpace(engineId);
        Status = status;
        ConfidenceScore = Guard.InRange(confidenceScore, 0d, 1d);
        Severity = severity;
        Explanation = Guard.NotNullOrWhiteSpace(explanation);
        AnalyzedAt = Guard.Utc(analyzedAt);

        if (status is DetectionStatus.Detected or DetectionStatus.Suspicious && string.IsNullOrWhiteSpace(threatName))
        {
            throw new ArgumentException("Une détection ou un soupçon doit nommer la menace.", nameof(threatName));
        }

        ThreatName = threatName;
        ThreatCategory = threatCategory;
    }

    public string EngineId { get; }

    public DetectionStatus Status { get; }

    public string? ThreatName { get; }

    public ThreatCategory ThreatCategory { get; }

    /// <summary>Niveau de confiance, compris entre 0 et 1.</summary>
    public double ConfidenceScore { get; }

    public ThreatSeverity Severity { get; }

    /// <summary>Explication lisible de la raison du verdict.</summary>
    public string Explanation { get; }

    public DateTime AnalyzedAt { get; }
}
