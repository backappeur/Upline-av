using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Logging;
using Upline.Security.Data.Models;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Logging;

/// <summary>Journal d'activité persistant (table ActivityLogs) doublé dans Serilog.</summary>
public interface IActivityJournal
{
    Task WriteAsync(LogLevelKind level, LogCategory category, string eventType, string message, CancellationToken cancellationToken);
}

public sealed partial class ActivityJournal(IActivityLogRepository repository, IClock clock, ILogger<ActivityJournal> logger) : IActivityJournal
{
    public async Task WriteAsync(LogLevelKind level, LogCategory category, string eventType, string message, CancellationToken cancellationToken)
    {
        LogActivity(logger, ToLogLevel(level), category, eventType, message);
        try
        {
            await repository.AddAsync(
                new ActivityLog
                {
                    Timestamp = clock.UtcNow,
                    Level = level,
                    Category = category,
                    EventType = eventType,
                    Message = message,
                    Source = "Agent",
                },
                cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // La journalisation ne doit jamais interrompre l'agent ; l'échec est tracé par Serilog.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogPersistFailed(logger, ex, eventType);
        }
    }

    private static LogLevel ToLogLevel(LogLevelKind level) => level switch
    {
        LogLevelKind.Debug => LogLevel.Debug,
        LogLevelKind.Information => LogLevel.Information,
        LogLevelKind.Warning => LogLevel.Warning,
        LogLevelKind.Error => LogLevel.Error,
        _ => LogLevel.Critical,
    };

    [LoggerMessage(Message = "[{Category}] {EventType} : {Message}")]
    private static partial void LogActivity(ILogger logger, LogLevel level, LogCategory category, string eventType, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Impossible d'enregistrer l'événement {EventType} dans la base")]
    private static partial void LogPersistFailed(ILogger logger, Exception exception, string eventType);
}

/// <summary>Audit des requêtes Named Pipe dans la table AuditLogs.</summary>
public sealed partial class RequestAuditor(IAuditLogRepository repository, IClock clock, ILogger<RequestAuditor> logger) : IRequestAuditor
{
    public async Task AuditAsync(RequestContext? context, LocalRequest request, ClientIdentity client, bool allowed, HandlerResult? result, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(client);

        var outcome = !allowed ? AuditOutcome.Denied
            : result is null ? AuditOutcome.Allowed
            : result.Success ? AuditOutcome.Succeeded
            : AuditOutcome.Failed;

        var operation = request.Operation ?? "<null>";
        try
        {
            await repository.AddAsync(
                new AuditLog
                {
                    Timestamp = clock.UtcNow,
                    Actor = client.UserName,
                    ActorSid = client.Sid,
                    ClientProcessId = client.ProcessId,
                    Operation = operation.Length <= 64 ? operation : operation[..64],
                    Outcome = outcome,
                    RequestId = request.RequestId == Guid.Empty ? null : request.RequestId,
                    Details = result?.ErrorCode is { } code ? $"{code} : {result.Message}" : null,
                },
                cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Un échec d'audit est tracé mais ne bloque pas la réponse.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogAuditFailed(logger, ex, operation);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Échec d'écriture de l'audit pour {Operation}")]
    private static partial void LogAuditFailed(ILogger logger, Exception exception, string operation);
}
