using Upline.Security.Contracts.Modules;

namespace Upline.Security.Data.Models;

/// <summary>Dernier état connu de chaque module (une ligne par module).</summary>
public sealed class EngineState : Entity
{
    public string ModuleId { get; set; } = string.Empty;

    public string Version { get; set; } = string.Empty;

    public ModuleStatus Status { get; set; }

    public string Message { get; set; } = string.Empty;

    public DateTime CheckedAt { get; set; }

    public DateTime? LastHealthyAt { get; set; }
}

public sealed class SignatureVersion : Entity
{
    public string Version { get; set; } = string.Empty;

    public DateTime PublishedAt { get; set; }

    public DateTime InstalledAt { get; set; }

    public long SignatureCount { get; set; }

    public string Sha256 { get; set; } = string.Empty;

    public bool IsActive { get; set; }
}

public sealed class YaraRuleSet : Entity
{
    public string Name { get; set; } = string.Empty;

    public string Version { get; set; } = string.Empty;

    public int RuleCount { get; set; }

    public string Sha256 { get; set; } = string.Empty;

    public DateTime InstalledAt { get; set; }

    public bool IsActive { get; set; }
}

public sealed class EngineError : Entity
{
    public string ModuleId { get; set; } = string.Empty;

    public string ErrorCode { get; set; } = string.Empty;

    public string Message { get; set; } = string.Empty;

    public string? Details { get; set; }

    public DateTime OccurredAt { get; set; }
}
