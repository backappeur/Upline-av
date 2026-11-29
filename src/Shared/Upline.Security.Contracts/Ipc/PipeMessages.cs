using System.Text.Json.Serialization;

namespace Upline.Security.Contracts.Ipc;

/// <summary>
/// Message échangé sur le Named Pipe. Trame : longueur (Int32 little-endian) + JSON UTF-8.
/// Le discriminant "kind" identifie le type de message.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(LocalRequest), "request")]
[JsonDerivedType(typeof(LocalResponse), "response")]
[JsonDerivedType(typeof(LocalNotification), "notification")]
public abstract record PipeMessage
{
    public int ProtocolVersion { get; init; } = PipeProtocol.CurrentVersion;
}

/// <summary>Requête de l'interface vers le service.</summary>
public sealed record LocalRequest : PipeMessage
{
    public required Guid RequestId { get; init; }

    public required string Operation { get; init; }

    /// <summary>Charge utile JSON propre à l'opération (peut être null).</summary>
    public string? PayloadJson { get; init; }
}

/// <summary>Réponse du service à une requête.</summary>
public sealed record LocalResponse : PipeMessage
{
    public required Guid RequestId { get; init; }

    public required bool Success { get; init; }

    public string? ErrorCode { get; init; }

    public string? Message { get; init; }

    public string? PayloadJson { get; init; }
}

/// <summary>Événement poussé par le service vers les clients connectés.</summary>
public sealed record LocalNotification : PipeMessage
{
    public required Guid NotificationId { get; init; }

    public required string EventType { get; init; }

    public required DateTime OccurredAt { get; init; }

    public string? PayloadJson { get; init; }
}
