namespace Upline.Security.Detection.Contracts;

/// <summary>
/// Contrat commun à tous les moteurs (signatures, SHA-256, YARA, heuristique).
/// Un moteur ne dépend jamais de WPF ni de SQLite.
/// </summary>
public interface IDetectionEngine
{
    string EngineId { get; }

    Version EngineVersion { get; }

    /// <summary>Indique si le moteur doit obligatoirement terminer pour qu'un verdict "Clean" soit possible.</summary>
    bool IsRequired { get; }

    Task<EngineHealth> GetHealthAsync(CancellationToken cancellationToken);

    /// <summary>Analyse un fichier. Le flux est en lecture seule et positionné au début.</summary>
    Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken);
}

/// <summary>État de santé simplifié d'un moteur.</summary>
public sealed record EngineHealth(string EngineId, bool IsOperational, string Message, DateTime CheckedAt);
