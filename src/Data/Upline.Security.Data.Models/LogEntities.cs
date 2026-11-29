using Upline.Security.Contracts.Logging;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Data.Models;

public sealed class ActivityLog : Entity
{
    public DateTime Timestamp { get; set; }

    public LogLevelKind Level { get; set; }

    public LogCategory Category { get; set; }

    public string EventType { get; set; } = string.Empty;

    public string Message { get; set; } = string.Empty;

    public string Source { get; set; } = string.Empty;
}

public sealed class SecurityEvent : Entity
{
    public DateTime Timestamp { get; set; }

    public string EventType { get; set; } = string.Empty;

    public ThreatSeverity Severity { get; set; }

    public string Description { get; set; } = string.Empty;

    public Guid? RelatedEntityId { get; set; }

    public string Source { get; set; } = string.Empty;
}

/// <summary>Trace d'audit des opérations demandées via le Named Pipe.</summary>
public sealed class AuditLog : Entity
{
    public DateTime Timestamp { get; set; }

    public string Actor { get; set; } = string.Empty;

    public string? ActorSid { get; set; }

    public int? ClientProcessId { get; set; }

    public string Operation { get; set; } = string.Empty;

    public string? Target { get; set; }

    public AuditOutcome Outcome { get; set; }

    public Guid? RequestId { get; set; }

    public string? Details { get; set; }
}
