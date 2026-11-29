using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Serilog;
using Serilog.Events;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core;
using Upline.Security.Agent.Service;
using Upline.Security.Common;

// UPLINE SECURITY Agent : service Windows autonome (LocalSystem). Exécutable aussi en
// console pour le développement : "Upline.Security.Agent.exe" sans le SCM.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

builder.Services.AddWindowsService(o => o.ServiceName = ProductInfo.ServiceName);

var agentOptions = new AgentOptions();
builder.Configuration.GetSection(AgentOptions.SectionName).Bind(agentOptions);
var paths = agentOptions.ResolvePaths();

var logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .Enrich.FromLogContext()
    .Enrich.WithProperty("Product", ProductInfo.ProductName)
    .WriteTo.Console(formatProvider: System.Globalization.CultureInfo.InvariantCulture)
    .WriteTo.File(
        Path.Combine(paths.Logs, "agent-.log"),
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: 30,
        fileSizeLimitBytes: 20 * 1024 * 1024,
        rollOnFileSizeLimit: true,
        formatProvider: System.Globalization.CultureInfo.InvariantCulture,
        outputTemplate: "{Timestamp:yyyy-MM-ddTHH:mm:ss.fffZ} [{Level:u3}] {SourceContext}: {Message:lj}{NewLine}{Exception}");

if (OperatingSystem.IsWindows())
{
    // La source est créée par le script d'installation (droits administrateur requis).
    logger = logger.WriteTo.EventLog(
        ProductInfo.EventLogSource,
        logName: "Application",
        manageEventSource: false,
        restrictedToMinimumLevel: LogEventLevel.Warning,
        formatProvider: System.Globalization.CultureInfo.InvariantCulture);
}

Log.Logger = logger.CreateLogger();
builder.Services.AddSerilog(dispose: true);

builder.Services.AddUplineAgentCore(agentOptions);
builder.Services.AddUplineModules();

try
{
    using var host = builder.Build();
    await host.RunAsync().ConfigureAwait(false);
    return 0;
}
#pragma warning disable CA1031 // Point d'entrée : toute erreur fatale est journalisée et renvoie un code de sortie non nul au SCM.
catch (Exception ex)
#pragma warning restore CA1031
{
    Log.Fatal(ex, "Arrêt fatal de l'agent UPLINE SECURITY");
    return 1;
}
finally
{
    await Log.CloseAndFlushAsync().ConfigureAwait(false);
}
