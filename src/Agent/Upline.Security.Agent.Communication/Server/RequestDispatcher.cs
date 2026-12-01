using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Licensing;

namespace Upline.Security.Agent.Communication.Server;

/// <summary>
/// Validation, autorisation, audit et routage des requêtes.
/// Seules les opérations de <see cref="OperationCatalog"/> possédant un gestionnaire sont exécutées.
/// </summary>
public sealed partial class RequestDispatcher
{
    private readonly Dictionary<string, IRequestHandler> _handlers;
    private readonly IRequestAuditor _auditor;
    private readonly ILogger<RequestDispatcher> _logger;
    private readonly ILicenseService? _license;

    public RequestDispatcher(IEnumerable<IRequestHandler> handlers, IRequestAuditor auditor, ILogger<RequestDispatcher> logger, IEnumerable<ILicenseService>? licenses = null)
    {
        ArgumentNullException.ThrowIfNull(handlers);
        _auditor = auditor;
        _logger = logger;
        _license = licenses?.FirstOrDefault();
        _handlers = new Dictionary<string, IRequestHandler>(StringComparer.Ordinal);
        foreach (var handler in handlers)
        {
            if (!OperationCatalog.All.ContainsKey(handler.Operation))
            {
                throw new InvalidOperationException($"Le gestionnaire '{handler.Operation}' ne correspond à aucune opération autorisée.");
            }

            if (!_handlers.TryAdd(handler.Operation, handler))
            {
                throw new InvalidOperationException($"Gestionnaire dupliqué pour '{handler.Operation}'.");
            }
        }
    }

    public IReadOnlyCollection<string> RegisteredOperations => _handlers.Keys;

    public async Task<LocalResponse> DispatchAsync(LocalRequest request, ClientIdentity client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(client);

        if (request.ProtocolVersion != PipeProtocol.CurrentVersion)
        {
            return Fail(request, ErrorCodes.UnsupportedProtocolVersion, $"Version de protocole {request.ProtocolVersion} non supportée (attendue : {PipeProtocol.CurrentVersion}).");
        }

        if (request.RequestId == Guid.Empty)
        {
            return Fail(request, ErrorCodes.InvalidRequest, "RequestId manquant.");
        }

        if (request.PayloadJson is { Length: > PipeProtocol.MaxRequestPayloadChars })
        {
            return Fail(request, ErrorCodes.InvalidPayload, "Charge utile trop volumineuse.");
        }

        if (request.Operation is null || request.Operation.Length > PipeProtocol.MaxOperationNameLength ||
            !OperationCatalog.TryGet(request.Operation, out var descriptor) ||
            !_handlers.TryGetValue(request.Operation, out var handler))
        {
            LogUnknownOperation(_logger, Truncate(request.Operation), client.UserName);
            await _auditor.AuditAsync(null, request, client, allowed: false, null, cancellationToken).ConfigureAwait(false);
            return Fail(request, ErrorCodes.UnknownOperation, "Opération inconnue ou non autorisée.");
        }

        var context = new RequestContext(request, client, descriptor);
        if (!OperationAuthorizer.IsAllowed(descriptor.Permission, client))
        {
            LogAccessDenied(_logger, request.Operation, client.UserName);
            await _auditor.AuditAsync(context, request, client, allowed: false, null, cancellationToken).ConfigureAwait(false);
            return Fail(request, ErrorCodes.AccessDenied, descriptor.Permission == OperationAccessLevel.Administer
                ? "Cette action nécessite un compte administrateur (interface lancée en mode élevé)."
                : "Client non authentifié.");
        }

        // Contrôle de licence : une action sur une fonctionnalité non incluse dans l'édition est refusée.
        if (_license is not null && EditionCatalog.OperationFeatures.TryGetValue(request.Operation, out var feature) && !_license.IsEnabled(feature))
        {
            var status = _license.GetStatus();
            var denied = HandlerResult.Fail(ErrorCodes.LicenseRequired,
                $"« {EditionCatalog.DescribeFr(feature)} » nécessite l'édition {EditionCatalog.NameOf(EditionCatalog.MinimumEditionFor(feature))} ou supérieure (édition actuelle : {EditionCatalog.NameOf(status.EffectiveEdition)}).");
            await _auditor.AuditAsync(context, request, client, allowed: false, denied, cancellationToken).ConfigureAwait(false);
            return new LocalResponse { RequestId = request.RequestId, Success = false, ErrorCode = denied.ErrorCode, Message = denied.Message };
        }

        HandlerResult result;
        try
        {
            result = await handler.HandleAsync(context, cancellationToken).ConfigureAwait(false);
        }
        catch (UplineValidationException ex)
        {
            result = HandlerResult.Fail(ErrorCodes.InvalidPayload, ex.Message);
        }
        catch (UplineBusyException ex)
        {
            result = HandlerResult.Fail(ErrorCodes.Busy, ex.Message);
        }
        catch (FeatureNotAvailableException ex)
        {
            result = HandlerResult.Fail(ErrorCodes.FeatureNotAvailable, ex.Message);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Une erreur d'un gestionnaire ne doit jamais faire tomber le service ni fuiter de détails.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogHandlerFailure(_logger, ex, request.Operation, request.RequestId);
            result = HandlerResult.Fail(ErrorCodes.InternalError, "Erreur interne du service. Consultez les journaux.");
        }

        if (descriptor.Permission != OperationAccessLevel.Read || !result.Success)
        {
            await _auditor.AuditAsync(context, request, client, allowed: true, result, cancellationToken).ConfigureAwait(false);
        }

        return new LocalResponse
        {
            RequestId = request.RequestId,
            Success = result.Success,
            ErrorCode = result.ErrorCode,
            Message = result.Message,
            PayloadJson = result.PayloadJson,
        };
    }

    private static LocalResponse Fail(LocalRequest request, string code, string message) => new()
    {
        RequestId = request.RequestId,
        Success = false,
        ErrorCode = code,
        Message = message,
    };

    private static string Truncate(string? value) =>
        value is null ? "<null>" : value.Length <= 64 ? value : value[..64] + "…";

    [LoggerMessage(Level = LogLevel.Warning, Message = "Opération refusée (inconnue) : {Operation} par {User}")]
    private static partial void LogUnknownOperation(ILogger logger, string operation, string user);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Accès refusé à {Operation} pour {User}")]
    private static partial void LogAccessDenied(ILogger logger, string operation, string user);

    [LoggerMessage(Level = LogLevel.Error, Message = "Échec du gestionnaire {Operation} (requête {RequestId})")]
    private static partial void LogHandlerFailure(ILogger logger, Exception exception, string operation, Guid requestId);
}

public static class OperationAuthorizer
{
    public static bool IsAllowed(OperationAccessLevel level, ClientIdentity client)
    {
        ArgumentNullException.ThrowIfNull(client);
        return level switch
        {
            OperationAccessLevel.Read or OperationAccessLevel.Operate => client.IsVerified,
            OperationAccessLevel.Administer => client.IsVerified && client.IsAdministrator,
            _ => false,
        };
    }
}
