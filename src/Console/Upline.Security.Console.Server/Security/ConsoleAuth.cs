using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;

namespace Upline.Security.Console.Server.Security;

public static class ConsoleClaims
{
    public const string UserId = "upline:uid";
    public const string Stamp = "upline:stamp";
    public const string AdministratorPolicy = "console-admin";
    public const string CsrfHeader = "X-Upline-Request";
    public const string CookieName = "UplineConsole.Session";
}

public static class ConsoleAuthExtensions
{
    public static IServiceCollection AddConsoleAuthentication(this IServiceCollection services, ConsoleOptions options)
    {
        services
            .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(o =>
            {
                o.Cookie.Name = ConsoleClaims.CookieName;
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Strict;
                o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                o.ExpireTimeSpan = TimeSpan.FromMinutes(options.SessionMinutes);
                o.SlidingExpiration = true;

                // API : pas de redirection vers une page de connexion, des codes HTTP.
                o.Events.OnRedirectToLogin = ctx =>
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return Task.CompletedTask;
                };
                o.Events.OnRedirectToAccessDenied = ctx =>
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return Task.CompletedTask;
                };

                // Compte désactivé ou mot de passe changé : la session est immédiatement invalidée.
                o.Events.OnValidatePrincipal = async ctx =>
                {
                    var id = ctx.Principal?.FindFirstValue(ConsoleClaims.UserId);
                    var stamp = ctx.Principal?.FindFirstValue(ConsoleClaims.Stamp);
                    var factory = ctx.HttpContext.RequestServices.GetRequiredService<IDbContextFactory<ConsoleDbContext>>();
                    await using var db = await factory.CreateDbContextAsync(ctx.HttpContext.RequestAborted);
                    var valid = Guid.TryParse(id, out var uid) &&
                                await db.Users.AnyAsync(u => u.Id == uid && !u.IsDisabled && u.SecurityStamp == stamp, ctx.HttpContext.RequestAborted);
                    if (!valid)
                    {
                        ctx.RejectPrincipal();
                        await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    }
                };
            });

        services.AddAuthorizationBuilder()
            .AddPolicy(ConsoleClaims.AdministratorPolicy, p => p.RequireAuthenticatedUser().RequireRole(nameof(ConsoleRole.Administrator)));
        return services;
    }

    public static ClaimsPrincipal CreatePrincipal(ConsoleUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var identity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.Name, user.UserName),
                new Claim(ClaimTypes.Role, user.Role.ToString()),
                new Claim(ConsoleClaims.UserId, user.Id.ToString("D")),
                new Claim(ConsoleClaims.Stamp, user.SecurityStamp),
            ],
            CookieAuthenticationDefaults.AuthenticationScheme);
        return new ClaimsPrincipal(identity);
    }

    /// <summary>
    /// Protection CSRF de l'API d'administration : toute requête qui modifie l'état doit porter un
    /// en-tête personnalisé (impossible à poser depuis un autre site sans autorisation CORS, jamais accordée),
    /// en plus du cookie SameSite=Strict.
    /// </summary>
    public static IApplicationBuilder UseConsoleCsrfProtection(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path;
            if (path.StartsWithSegments("/api/admin", StringComparison.Ordinal) &&
                !HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method) &&
                context.Request.Headers[ConsoleClaims.CsrfHeader] != "1")
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                await context.Response.WriteAsJsonAsync(new { error = "csrf", message = "En-tête de requête manquant." });
                return;
            }

            await next();
        });

    public static IApplicationBuilder UseConsoleSecurityHeaders(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
            headers.ContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
            if (context.Request.Path.StartsWithSegments("/api", StringComparison.Ordinal))
            {
                headers.CacheControl = "no-store";
            }

            await next();
        });

    public static string Actor(this ClaimsPrincipal user) => user?.Identity?.Name ?? "anonyme";

    public static string? RemoteAddress(this HttpContext context) => context?.Connection.RemoteIpAddress?.ToString();
}
