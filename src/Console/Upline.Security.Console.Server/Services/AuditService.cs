using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;

namespace Upline.Security.Console.Server.Services;

/// <summary>Journal d'audit des actions d'administration (qui, quoi, sur quoi, d'où, résultat).</summary>
public sealed class AuditService(IDbContextFactory<ConsoleDbContext> factory, TimeProvider time)
{
    public async Task WriteAsync(string actor, string action, string? target, string? details, string? remoteAddress, bool success = true, CancellationToken cancellationToken = default)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        db.Audit.Add(new AuditEntry
        {
            At = time.GetUtcNow().UtcDateTime,
            Actor = Limit(actor, 64),
            Action = Limit(action, 64),
            Target = target is null ? null : Limit(target, 255),
            Details = details is null ? null : Limit(details, 2000),
            RemoteAddress = remoteAddress,
            Success = success,
        });
        await db.SaveChangesAsync(cancellationToken);
    }

    private static string Limit(string value, int max) => value.Length <= max ? value : value[..max];
}
