using System.Diagnostics.CodeAnalysis;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Communication.Server;

public sealed record RequestContext(LocalRequest Request, ClientIdentity Client, OperationDescriptor Descriptor)
{
    /// <summary>Désérialise et valide la charge utile ; lève une erreur de validation si elle est absente ou invalide.</summary>
    public T GetPayload<T>()
        where T : class
    {
        if (string.IsNullOrWhiteSpace(Request.PayloadJson))
        {
            throw new UplineValidationException("Charge utile requise.");
        }

        try
        {
            return PipeProtocol.Deserialize<T>(Request.PayloadJson) ?? throw new UplineValidationException("Charge utile vide.");
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new UplineValidationException($"Charge utile invalide : {ex.Message}", ex);
        }
    }

    public T GetPayloadOrDefault<T>(T defaultValue)
        where T : class =>
        string.IsNullOrWhiteSpace(Request.PayloadJson) ? defaultValue : GetPayload<T>();
}

public sealed record HandlerResult(bool Success, string? ErrorCode, string? Message, string? PayloadJson)
{
    public static HandlerResult Ok<T>(T payload) => new(true, null, null, PipeProtocol.Serialize(payload));

    public static HandlerResult Fail(string errorCode, string message) => new(false, errorCode, message, null);

    [SuppressMessage("Design", "CA1000", Justification = "Fabrique utilitaire.")]
    public static HandlerResult NotAvailable(string feature, string plannedRelease) =>
        Fail(ErrorCodes.FeatureNotAvailable, $"« {feature} » n'est pas disponible dans {ProductInfo.ReleaseName} (prévu : {plannedRelease}).");
}

/// <summary>Traitement d'une opération de la liste blanche.</summary>
public interface IRequestHandler
{
    string Operation { get; }

    Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken);
}

/// <summary>Trace d'audit des requêtes (implémentée par l'agent, persistée en base).</summary>
public interface IRequestAuditor
{
    Task AuditAsync(RequestContext? context, LocalRequest request, ClientIdentity client, bool allowed, HandlerResult? result, CancellationToken cancellationToken);
}
