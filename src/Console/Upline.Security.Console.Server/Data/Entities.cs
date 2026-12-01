using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Protection;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Console.Server.Data;

// Toutes les dates sont en UTC.

/// <summary>Poste inscrit. Les colonnes résument le dernier rapport ; le rapport complet est conservé en JSON.</summary>
public sealed class Device
{
    public Guid Id { get; set; }

    public required string MachineName { get; set; }

    public Guid? GroupId { get; set; }

    public DeviceGroup? Group { get; set; }

    /// <summary>SHA-256 du secret du poste (jamais le secret lui-même).</summary>
    public required string SecretHash { get; set; }

    public DateTime EnrolledAt { get; set; }

    public DateTime? LastSeenAt { get; set; }

    public string? LastAddress { get; set; }

    public string AgentVersion { get; set; } = string.Empty;

    public string? ReleaseName { get; set; }

    public string? Edition { get; set; }

    public string? OsName { get; set; }

    public string? OsVersion { get; set; }

    public string? ProductType { get; set; }

    public ProtectionLevel? ProtectionLevel { get; set; }

    /// <summary>Surveillance des fichiers en temps réel réellement active (selon l'agent).</summary>
    public bool RealtimeEnabled { get; set; }

    /// <summary>Au moins un moteur de détection en défaut.</summary>
    public bool EngineFault { get; set; }

    public string? SignaturesVersion { get; set; }

    public DateTime? SignaturesPublishedAt { get; set; }

    public string? YaraRulesVersion { get; set; }

    public int ThreatsTotal { get; set; }

    public int QuarantineCount { get; set; }

    public DateTime? LastScanAt { get; set; }

    public string? LastScanStatus { get; set; }

    public bool ScanRunning { get; set; }

    public Guid? AppliedPolicyId { get; set; }

    public int? AppliedPolicyRevision { get; set; }

    public bool PolicyHasErrors { get; set; }

    public string? LastReportJson { get; set; }

    public bool IsRevoked { get; set; }

    public DateTime? RevokedAt { get; set; }
}

/// <summary>Groupe de postes ; un groupe porte au plus une politique.</summary>
public sealed class DeviceGroup
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public string? Description { get; set; }

    public Guid? PolicyId { get; set; }

    public Policy? Policy { get; set; }

    public bool IsDefault { get; set; }

    public DateTime CreatedAt { get; set; }
}

/// <summary>Politique de sécurité. Chaque modification incrémente la révision, ce qui la redistribue aux postes.</summary>
public sealed class Policy
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public string? Description { get; set; }

    public int Revision { get; set; } = 1;

    /// <summary>Planification imposée (JSON <see cref="ScheduledScanPolicy"/>), null = non imposée.</summary>
    public string? ScheduledScanJson { get; set; }

    /// <summary>Mises à jour imposées (JSON <see cref="UpdatePolicy"/>), null = non imposées.</summary>
    public string? UpdatesJson { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

/// <summary>Menace remontée par un poste (identifiant d'origine conservé pour l'idempotence).</summary>
public sealed class DeviceThreat
{
    public long Id { get; set; }

    public Guid DeviceId { get; set; }

    public Device? Device { get; set; }

    public Guid ThreatId { get; set; }

    public DateTime DetectedAt { get; set; }

    public required string ThreatName { get; set; }

    public ThreatCategory Category { get; set; }

    public ThreatSeverity Severity { get; set; }

    public DetectionStatus Status { get; set; }

    public required string FilePath { get; set; }

    public double ConfidenceScore { get; set; }

    public string ActionTaken { get; set; } = "None";

    public DateTime ReceivedAt { get; set; }
}

public sealed class ConsoleCommand
{
    public Guid Id { get; set; }

    public Guid DeviceId { get; set; }

    public Device? Device { get; set; }

    public required string Command { get; set; }

    public Guid? QuarantineItemId { get; set; }

    public string? Target { get; set; }

    public ManagementCommandStatus Status { get; set; }

    public required string CreatedBy { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime ExpiresAt { get; set; }

    public DateTime? SentAt { get; set; }

    public DateTime? CompletedAt { get; set; }

    public string? ResultCode { get; set; }

    public string? ResultMessage { get; set; }
}

/// <summary>Jeton d'inscription : seule son empreinte est stockée ; il n'est affiché qu'à sa création.</summary>
public sealed class EnrollmentToken
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    public required string TokenHash { get; set; }

    /// <summary>Quatre premiers caractères, pour reconnaître le jeton sans l'exposer.</summary>
    public required string Prefix { get; set; }

    public Guid? GroupId { get; set; }

    public DeviceGroup? Group { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime ExpiresAt { get; set; }

    public int MaxUses { get; set; }

    public int Uses { get; set; }

    public bool IsRevoked { get; set; }

    public required string CreatedBy { get; set; }
}

public enum ConsoleRole
{
    /// <summary>Lecture seule.</summary>
    Viewer = 0,

    /// <summary>Tout, y compris politiques, commandes, comptes.</summary>
    Administrator = 1,
}

public sealed class ConsoleUser
{
    public Guid Id { get; set; }

    public required string UserName { get; set; }

    public required string PasswordHash { get; set; }

    public ConsoleRole Role { get; set; }

    public int FailedAttempts { get; set; }

    public DateTime? LockedUntil { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime? LastLoginAt { get; set; }

    public bool MustChangePassword { get; set; }

    public bool IsDisabled { get; set; }

    /// <summary>Change à chaque changement de mot de passe : invalide les sessions ouvertes.</summary>
    public required string SecurityStamp { get; set; }
}

public sealed class AuditEntry
{
    public long Id { get; set; }

    public DateTime At { get; set; }

    public required string Actor { get; set; }

    public required string Action { get; set; }

    public string? Target { get; set; }

    public string? Details { get; set; }

    public string? RemoteAddress { get; set; }

    public bool Success { get; set; } = true;
}
