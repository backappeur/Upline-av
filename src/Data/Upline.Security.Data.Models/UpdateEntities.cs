using Upline.Security.Contracts.Updates;

namespace Upline.Security.Data.Models;

public sealed class UpdatePackage : Entity
{
    public string PackageId { get; set; } = string.Empty;

    public string Version { get; set; } = string.Empty;

    public UpdateType UpdateType { get; set; }

    public string Sha256 { get; set; } = string.Empty;

    public long SizeBytes { get; set; }

    public DateTime PublishedAt { get; set; }

    public DateTime ReceivedAt { get; set; }

    public UpdateStatus Status { get; set; }

    public string? StoredFileName { get; set; }

    public List<UpdateVerification> Verifications { get; set; } = [];
}

public sealed class UpdateHistoryEntry : Entity
{
    public Guid UpdatePackageId { get; set; }

    public UpdatePackage? UpdatePackage { get; set; }

    public string? FromVersion { get; set; }

    public string ToVersion { get; set; } = string.Empty;

    public UpdateStatus Status { get; set; }

    public DateTime StartedAt { get; set; }

    public DateTime? CompletedAt { get; set; }

    public string? Message { get; set; }
}

public sealed class UpdateVerification : Entity
{
    public Guid UpdatePackageId { get; set; }

    public UpdatePackage? UpdatePackage { get; set; }

    public VerificationStep Step { get; set; }

    public bool Succeeded { get; set; }

    public string? Details { get; set; }

    public DateTime VerifiedAt { get; set; }
}
