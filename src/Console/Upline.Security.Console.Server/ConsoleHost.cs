using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Serilog;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Console.Server.Security;
using Upline.Security.Console.Server.Services;

namespace Upline.Security.Console.Server;

public static class ConsoleHost
{
    /// <summary>Construit l'application (réutilisé par les tests et l'outil de démonstration).</summary>
    /// <param name="webRoot">Dossier de l'interface web ; par défaut « wwwroot » à côté de l'exécutable.</param>
    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null, string? webRoot = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
            WebRootPath = webRoot ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"),
        });
        configure?.Invoke(builder);
        builder.Host.UseWindowsService(o => o.ServiceName = "UplineSecurityConsole");

        var options = new ConsoleOptions();
        builder.Configuration.GetSection(ConsoleOptions.SectionName).Bind(options);
        var errors = options.Validate();
        if (errors.Count > 0)
        {
            throw new InvalidOperationException("Configuration de la console invalide : " + string.Join(" ", errors));
        }

        var dataRoot = options.ResolveDataRoot();
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(Path.Combine(dataRoot, "Logs"));
        DataDirectoryAcl.Restrict(dataRoot);

        builder.Services.AddSerilog((_, log) => log
            .ReadFrom.Configuration(builder.Configuration)
            .WriteTo.Console(formatProvider: System.Globalization.CultureInfo.InvariantCulture)
            .WriteTo.File(Path.Combine(dataRoot, "Logs", "console-.log"), rollingInterval: RollingInterval.Day, retainedFileCountLimit: 30, formatProvider: System.Globalization.CultureInfo.InvariantCulture));

        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddDbContextFactory<ConsoleDbContext>(o => o.UseSqlite($"Data Source={Path.Combine(dataRoot, "console.db")};Cache=Shared;Pooling=True"));
        builder.Services.AddSingleton<AuditService>();
        builder.Services.AddSingleton<AgentGateway>();
        builder.Services.AddSingleton<FleetQueries>();
        builder.Services.AddSingleton<ConsoleBootstrapper>();
        builder.Services.AddSingleton<ConsoleMaintenance>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ConsoleMaintenance>());
        var keys = builder.Services.AddDataProtection()
            .SetApplicationName("UPLINE SECURITY Console")
            .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataRoot, "Keys")));
        if (OperatingSystem.IsWindows())
        {
            keys.ProtectKeysWithDpapi(protectToLocalMachine: true);
        }

        builder.Services.AddConsoleAuthentication(options);
        builder.Services.AddConsoleRateLimits();
        builder.Services.ConfigureHttpJsonOptions(o =>
        {
            o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
            o.SerializerOptions.MaxDepth = 32;
        });
        builder.Services.Configure<ForwardedHeadersOptions>(o => o.ForwardedHeaders = ForwardedHeaders.None);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = Contracts.Management.ManagementProtocol.MaxRequestBytes;
        });

        var app = builder.Build();
        app.Services.GetRequiredService<ConsoleBootstrapper>().InitializeAsync(CancellationToken.None).GetAwaiter().GetResult();

        if (!app.Environment.IsDevelopment())
        {
            app.UseHsts();
        }

        app.UseConsoleSecurityHeaders();
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseConsoleCsrfProtection();
        app.MapAgentApi();
        app.MapAdminApi();
        app.MapGet("/healthz", () => Results.Ok(new { status = "ok", version = ConsoleVersion.Current }));
        app.MapFallbackToFile("index.html");
        return app;
    }
}
