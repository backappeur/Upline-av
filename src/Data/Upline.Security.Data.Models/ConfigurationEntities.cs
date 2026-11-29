using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Scanning;

namespace Upline.Security.Data.Models;

public sealed class AppSetting : Entity
{
    public string Key { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    public DateTime UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

public sealed class ProtectionSetting : Entity
{
    public ProtectionComponent Component { get; set; }

    public bool IsEnabled { get; set; }

    public DateTime UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

public sealed class ScanSetting : Entity
{
    public ScanType ScanType { get; set; }

    public long MaxFileSizeBytes { get; set; }

    public bool ScanArchives { get; set; }

    public int MaxCpuPercent { get; set; } = 50;

    public DateTime UpdatedAt { get; set; }
}

public sealed class Exclusion : Entity
{
    public ExclusionKind Kind { get; set; }

    public ExclusionScope Scope { get; set; }

    public string Value { get; set; } = string.Empty;

    public string? Reason { get; set; }

    public bool IsEnabled { get; set; } = true;

    public DateTime CreatedAt { get; set; }

    public string CreatedBy { get; set; } = string.Empty;
}

public sealed class ScheduledTask : Entity
{
    public string Name { get; set; } = string.Empty;

    public ScheduledTaskType TaskType { get; set; }

    public ScanType? ScanType { get; set; }

    /// <summary>Expression de récurrence (format défini en V2.0 avec le planificateur).</summary>
    public string Recurrence { get; set; } = string.Empty;

    public bool IsEnabled { get; set; }

    public DateTime? NextRunAt { get; set; }

    public DateTime? LastRunAt { get; set; }

    public DateTime CreatedAt { get; set; }
}
