using Upline.Security.Contracts.Quarantine;

namespace Upline.Security.Data.Models;

public sealed class QuarantineItemRecord : Entity
{
    public Guid? ThreatEventId { get; set; }

    public ThreatEvent? ThreatEvent { get; set; }

    public string OriginalPath { get; set; } = string.Empty;

    /// <summary>Nom du fichier chiffré/isolé dans le répertoire Quarantine (jamais un chemin).</summary>
    public string StoredFileName { get; set; } = string.Empty;

    public string Sha256 { get; set; } = string.Empty;

    public long FileSize { get; set; }

    public string ThreatName { get; set; } = string.Empty;

    public QuarantineStatus Status { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public List<QuarantineAction> Actions { get; set; } = [];
}

public sealed class QuarantineAction : Entity
{
    public Guid QuarantineItemId { get; set; }

    public QuarantineItemRecord? QuarantineItem { get; set; }

    public QuarantineActionType ActionType { get; set; }

    public OperationResult Result { get; set; }

    public string PerformedBy { get; set; } = string.Empty;

    public DateTime PerformedAt { get; set; }

    public string? Message { get; set; }
}
