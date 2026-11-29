using Upline.Security.Common;

namespace Upline.Security.Detection.Contracts;

/// <summary>Résultat d'un moteur, accompagné de l'identité exacte du moteur qui l'a produit.</summary>
public sealed record EngineVerdict(string EngineId, string EngineVersion, bool IsRequired, DetectionResult Result);

/// <summary>
/// Verdict final d'un fichier après corrélation de tous les moteurs. Le statut <see cref="DetectionStatus.Clean"/>
/// n'est possible que si tous les moteurs requis ont terminé leur analyse.
/// </summary>
public sealed record FileVerdict(
    string FilePath,
    string? Sha256,
    long FileSize,
    DetectionStatus Status,
    string? ThreatName,
    ThreatCategory Category,
    ThreatSeverity Severity,
    double ConfidenceScore,
    IReadOnlyList<string> Reasons,
    IReadOnlyList<EngineVerdict> Engines,
    DateTime AnalyzedAt,
    bool FromCache = false)
{
    public bool IsThreat => Status is DetectionStatus.Detected or DetectionStatus.Suspicious;
}

/// <summary>Analyse complète d'un fichier (empreinte, moteurs, corrélation).</summary>
public interface IFileAnalyzer
{
    Task<FileVerdict> AnalyzeFileAsync(Guid scanId, string filePath, CancellationToken cancellationToken);
}

/// <summary>Liste des fichiers connus comme sains (gestion des faux positifs).</summary>
public interface IKnownGoodProvider
{
    bool IsKnownGood(string sha256, out string reason);
}

/// <summary>Informations sur le contenu de détection installé (bases et règles), pour l'affichage.</summary>
public interface IDetectionContentProvider
{
    DetectionContentInfo GetContentInfo();
}

public sealed record DetectionContentInfo(
    string? SignaturesVersion,
    int SignatureCount,
    DateTime? SignaturesPublishedAt,
    string? YaraRulesVersion,
    int YaraRuleCount,
    string? SignaturesSha256 = null,
    string? YaraRulesSha256 = null);

/// <summary>Moteur de corrélation : regroupe les résultats et produit un verdict expliqué.</summary>
public interface IDetectionScorer
{
    FileVerdict Score(string filePath, string sha256, long fileSize, IReadOnlyList<EngineVerdict> results, string? knownGoodReason, DateTime analyzedAt);
}

/// <summary>Garde-fous sur les entrées des moteurs.</summary>
public static class DetectionLimits
{
    /// <summary>Durée maximale d'un moteur pour un fichier avant d'être considéré en erreur.</summary>
    public static readonly TimeSpan EngineTimeout = TimeSpan.FromSeconds(30);

    public static string Describe(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return exception switch
        {
            UnauthorizedAccessException => "Accès refusé.",
            FileNotFoundException => "Fichier introuvable (supprimé pendant l'analyse ?).",
            DirectoryNotFoundException => "Dossier introuvable.",
            PathTooLongException => "Chemin trop long.",
            IOException io => $"Erreur de lecture : {io.Message}",
            _ => exception.Message,
        };
    }

    public static string ShortHash(string sha256) => Sha256Hash.Normalize(sha256)[..12];
}

/// <summary>Emplacements du contenu de détection (fournis par l'agent).</summary>
public sealed record DetectionPaths(string SignaturesDirectory);
