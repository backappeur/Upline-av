using Upline.Security.Common;

namespace Upline.Security.Detection.Contracts;

/// <summary>Contexte transmis à chaque moteur pour l'analyse d'un fichier.</summary>
public sealed record ScanContext
{
    public ScanContext(Guid scanId, string filePath, string sha256, long fileSize, DateTime startedAt)
    {
        ScanId = Guard.NotEmpty(scanId);
        FilePath = Guard.NotNullOrWhiteSpace(filePath);
        Sha256 = Sha256Hash.Normalize(sha256);
        FileSize = Guard.NotNegative(fileSize);
        StartedAt = Guard.Utc(startedAt);
    }

    public Guid ScanId { get; }

    public string FilePath { get; }

    public string Sha256 { get; }

    public long FileSize { get; }

    public DateTime StartedAt { get; }
}
