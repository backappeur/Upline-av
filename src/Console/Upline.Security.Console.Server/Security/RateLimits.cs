using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace Upline.Security.Console.Server.Security;

/// <summary>Limites par adresse IP : connexion (force brute), inscription, rapports des postes.</summary>
public static class RateLimits
{
    public const string Login = "login";
    public const string Enroll = "enroll";
    public const string Agent = "agent";

    public static IServiceCollection AddConsoleRateLimits(this IServiceCollection services) =>
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy(Login, ctx => Partition(ctx, 10, TimeSpan.FromMinutes(1)));
            o.AddPolicy(Enroll, ctx => Partition(ctx, 30, TimeSpan.FromMinutes(1)));
            o.AddPolicy(Agent, ctx => Partition(ctx, 600, TimeSpan.FromMinutes(1)));
        });

    private static RateLimitPartition<string> Partition(HttpContext ctx, int permits, TimeSpan window) =>
        RateLimitPartition.GetFixedWindowLimiter(
            ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = window, QueueLimit = 0 });
}
