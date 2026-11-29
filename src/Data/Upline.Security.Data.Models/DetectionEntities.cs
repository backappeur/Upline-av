using Upline.Security.Detection.Contracts;

namespace Upline.Security.Data.Models;

public sealed class ThreatDefinition : Entity
{
    public string Name { get; set; } = string.Empty;

    public ThreatCategory Category { get; set; }

    public ThreatSeverity Severity { get; set; }

    public string? Description { get; set; }

    public DateTime CreatedAt { get; set; }
}

public sealed class ThreatEvent : Entity
{
    public Guid? ScanJobId { get; set; }

    public ScanJob? ScanJob { get; set; }

    public Guid? ScannedFileId { get; set; }

    public ScannedFile? ScannedFile { get; set; }

    public Guid? ThreatDefinitionId { get; set; }

    public ThreatDefinition? ThreatDefinition { get; set; }

    public string ThreatName { get; set; } = string.Empty;

    public ThreatCategory Category { get; set; }

    public ThreatSeverity Severity { get; set; }

    public DetectionStatus Status { get; set; }

    public double ConfidenceScore { get; set; }

    public string FilePath { get; set; } = string.Empty;

    public string? Sha256 { get; set; }

    public ThreatSource Source { get; set; }

    public ThreatAction ActionTaken { get; set; }

    public DateTime DetectedAt { get; set; }
}

public sealed class DetectionEngineResult : Entity
{
    public Guid ScannedFileId { get; set; }

    public ScannedFile? ScannedFile { get; set; }

    public string EngineId { get; set; } = string.Empty;

    public string EngineVersion { get; set; } = string.Empty;

    public DetectionStatus Status { get; set; }

    public string? ThreatName { get; set; }

    public ThreatCategory ThreatCategory { get; set; }

    public double ConfidenceScore { get; set; }

    public ThreatSeverity Severity { get; set; }

    public string Explanation { get; set; } = string.Empty;

    public DateTime AnalyzedAt { get; set; }
}
