using Upline.Security.Console.Server.Security;
using Upline.Security.Console.Server.Services;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Console.Server.Endpoints;

/// <summary>API des postes (/api/agent/v1). Authentification par secret de poste, jamais par cookie.</summary>
public static class AgentEndpoints
{
    public static void MapAgentApi(this IEndpointRouteBuilder app)
    {
        app.MapPost(ManagementProtocol.EnrollPath, async (HttpContext ctx, AgentGateway gateway, CancellationToken ct) =>
        {
            var request = await ReadAsync<EnrollRequest>(ctx, ct);
            if (request is null || request.Validate().Count > 0)
            {
                return Results.BadRequest(new ErrorDto("invalid", "Demande d'inscription invalide."));
            }

            var response = await gateway.EnrollAsync(request, ctx.RemoteAddress(), ct);
            return response is null
                ? Results.BadRequest(new ErrorDto("token", "Jeton d'inscription invalide, expiré ou épuisé."))
                : Results.Json(response, ManagementJson.Options);
        }).RequireRateLimiting(RateLimits.Enroll);

        app.MapPost(ManagementProtocol.ReportPath, async (HttpContext ctx, AgentGateway gateway, CancellationToken ct) =>
        {
            var (deviceId, auth) = await AuthenticateAsync(ctx, gateway, ct);
            if (auth != AgentAuthResult.Ok)
            {
                return Refused(auth);
            }

            var report = await ReadAsync<DeviceReport>(ctx, ct);
            if (report is null || report.ProtocolVersion != ManagementProtocol.CurrentVersion || report.Platform is null)
            {
                return Results.BadRequest(new ErrorDto("invalid", "Rapport invalide."));
            }

            var response = await gateway.ReceiveReportAsync(deviceId, report, ctx.RemoteAddress(), ct);
            return Results.Json(response, ManagementJson.Options);
        }).RequireRateLimiting(RateLimits.Agent);

        app.MapPost(ManagementProtocol.CommandResultPathPrefix + "{commandId:guid}/result", async (Guid commandId, HttpContext ctx, AgentGateway gateway, CancellationToken ct) =>
        {
            var (deviceId, auth) = await AuthenticateAsync(ctx, gateway, ct);
            if (auth != AgentAuthResult.Ok)
            {
                return Refused(auth);
            }

            var result = await ReadAsync<CommandResultRequest>(ctx, ct);
            if (result is null || result.Validate().Count > 0)
            {
                return Results.BadRequest(new ErrorDto("invalid", "Résultat invalide."));
            }

            return await gateway.ReceiveCommandResultAsync(deviceId, commandId, result, ct) ? Results.NoContent() : Results.NotFound();
        }).RequireRateLimiting(RateLimits.Agent);
    }

    private static IResult Refused(AgentAuthResult auth) =>
        auth == AgentAuthResult.Revoked ? Results.StatusCode(StatusCodes.Status410Gone) : Results.Unauthorized();

    private static async Task<(Guid DeviceId, AgentAuthResult Result)> AuthenticateAsync(HttpContext ctx, AgentGateway gateway, CancellationToken ct)
    {
        var header = ctx.Request.Headers.Authorization.ToString();
        var secret = header.StartsWith("Bearer ", StringComparison.Ordinal) ? header["Bearer ".Length..].Trim() : null;
        if (!Guid.TryParse(ctx.Request.Headers[ManagementProtocol.DeviceIdHeader].ToString(), out var deviceId))
        {
            return (Guid.Empty, AgentAuthResult.Unauthorized);
        }

        return (deviceId, await gateway.AuthenticateAsync(deviceId, secret, ct));
    }

    /// <summary>Lecture bornée (taille, profondeur) avec les options du protocole ; null si illisible.</summary>
    private static async Task<T?> ReadAsync<T>(HttpContext ctx, CancellationToken ct)
        where T : class
    {
        if (ctx.Request.ContentLength is > ManagementProtocol.MaxRequestBytes)
        {
            return null;
        }

        try
        {
            return await ctx.Request.ReadFromJsonAsync<T>(ManagementJson.Options, ct);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException or BadHttpRequestException)
        {
            return null;
        }
    }
}
