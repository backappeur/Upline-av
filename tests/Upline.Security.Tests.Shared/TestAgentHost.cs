using System.IO.Pipes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core;
using Upline.Security.Agent.Service;
using Upline.Security.Data.Local;
using Upline.Security.Protection.Ransomware;

namespace Upline.Security.Tests.Shared;

/// <summary>Identité imposée pour tester les règles d'autorisation.</summary>
public sealed class FixedIdentityResolver(ClientIdentity identity) : IClientIdentityResolver
{
    public ClientIdentity Identity { get; set; } = identity;

    public ClientIdentity Resolve(NamedPipeServerStream pipe) => Identity;
}

/// <summary>
/// Agent complet (mêmes enregistrements que le service Windows) hébergé dans le processus
/// de test, avec un répertoire de données et un nom de pipe uniques.
/// </summary>
public sealed class TestAgentHost : IAsyncDisposable
{
    private TestAgentHost(IHost host, string dataRoot, string pipeName, FixedIdentityResolver? identity)
    {
        Host = host;
        DataRoot = dataRoot;
        PipeName = pipeName;
        Identity = identity;
    }

    public IHost Host { get; }

    public string DataRoot { get; }

    public string PipeName { get; }

    public FixedIdentityResolver? Identity { get; }

    public static async Task<TestAgentHost> StartAsync(string? dataRoot = null, ClientIdentity? identity = null, string? pipeName = null, Action<IServiceCollection>? configure = null)
    {
        dataRoot ??= Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        pipeName ??= "upline-test-" + Guid.NewGuid().ToString("N")[..12];
        var options = new AgentOptions { DataRoot = dataRoot, PipeName = pipeName, MaxPipeConnections = 4, HardenDataDirectories = false };

        var builder = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        FixedIdentityResolver? resolver = null;
        if (identity is not null)
        {
            resolver = new FixedIdentityResolver(identity);
            builder.Services.AddSingleton<IClientIdentityResolver>(resolver);
        }

        builder.Services.AddUplineAgentCore(options);
        builder.Services.AddUplineModules();

        // Anti-ransomware : aucun dossier personnel protégé par défaut (pas de leurres chez le développeur),
        // session ETW propre à l'instance. Les tests qui l'exercent configurent leurs propres dossiers.
        builder.Services.Replace(ServiceDescriptor.Singleton(new RansomwareEnvironment([dataRoot], "UplineSecurity-Test-" + pipeName, () => [])));
        configure?.Invoke(builder.Services);
        var host = builder.Build();
        await host.StartAsync();
        return new TestAgentHost(host, dataRoot, pipeName, resolver);
    }

    public async Task<AgentPipeClient> ConnectAsync()
    {
        var client = new AgentPipeClient(new AgentClientOptions(PipeName, TimeSpan.FromSeconds(10), RequireServiceSession: false));
        await client.ConnectAsync(TimeSpan.FromSeconds(5), CancellationToken.None);
        return client;
    }

    public UplineDbContext CreateDbContext() =>
        Host.Services.GetRequiredService<IDbContextFactory<UplineDbContext>>().CreateDbContext();

    public async Task StopAsync() => await Host.StopAsync();

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Host.StopAsync();
        }
        catch (ObjectDisposedException)
        {
        }

        Host.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
    }

    public static ClientIdentity StandardUser { get; } = new("TEST\\user", "S-1-5-21-1-1-1-1001", IsAdministrator: false, IsVerified: true, ProcessId: 1234);

    public static ClientIdentity Administrator { get; } = new("TEST\\admin", "S-1-5-21-1-1-1-500", IsAdministrator: true, IsVerified: true, ProcessId: 4321);
}
