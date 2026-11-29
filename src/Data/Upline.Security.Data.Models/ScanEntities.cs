using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Data.Models;

public sealed class ScanJob : Entity
{
    public ScanType ScanType { get; set; }

    public ScanStatus Status { get; set; }

    public ScanTrigger Trigger { get; set; }

    public string RequestedBy { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    public DateTime? StartedAt { get; set; }

    public DateTime? CompletedAt { get; set; }

    public long FilesScanned { get; set; }

    public int ThreatsFound { get; set; }

    public int ErrorsCount { get; set; }

    public List<ScanTarget> Targets { get; set; } = [];

    public List<ScannedFile> Files { get; set; } = [];

    public ScanResult? Result { get; set; }
}

public sealed class ScanTarget : Entity
{
    public Guid ScanJobId { get; set; }

    public ScanJob? ScanJob { get; set; }

    public ScanTargetKind Kind { get; set; }

    public string Path { get; set; } = string.Empty;
}

/// <summary>Résultat consolidé d'une analyse (1:1 avec ScanJob).</summary>
public sealed class ScanResult : Entity
{
    public Guid ScanJobId { get; set; }

    public ScanJob? ScanJob { get; set; }

    public DetectionStatus Verdict { get; set; }

    public long TotalBytes { get; set; }

    public long DurationMs { get; set; }

    public string EnginesUsed { get; set; } = string.Empty;

    public string? Notes { get; set; }

    public DateTime CreatedAt { get; set; }
}

/// <summary>Métadonnées d'un fichier analysé. Le contenu n'est jamais stocké.</summary>
public sealed class ScannedFile : Entity
{
    public Guid ScanJobId { get; set; }

    public ScanJob? ScanJob { get; set; }

    public string FilePath { get; set; } = string.Empty;

    public string? Sha256 { get; set; }

    public long FileSize { get; set; }

    public DetectionStatus Verdict { get; set; }

    public string? ErrorMessage { get; set; }

    public DateTime ScannedAt { get; set; }

    public List<DetectionEngineResult> EngineResults { get; set; } = [];
}
