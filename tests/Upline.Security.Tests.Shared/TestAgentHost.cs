using System.IO.Pipes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core;
using Upline.Security.Agent.Service;
using Upline.Security.Data.Local;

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

    public static async Task<TestAgentHost> StartAsync(string? dataRoot = null, ClientIdentity? identity = null, string? pipeName = null, Action<IServiceCollection>? configure = null, IReadOnlyList<string>? realtimeRoots = null, FakeProcessStartSource? processStarts = null)
    {
        dataRoot ??= Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        pipeName ??= "upline-test-" + Guid.NewGuid().ToString("N")[..12];
        var options = new AgentOptions { DataRoot = dataRoot, PipeName = pipeName, MaxPipeConnections = 4, HardenDataDirectories = false, RealtimeDefaultRoots = realtimeRoots ?? [] };

        var builder = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        FixedIdentityResolver? resolver = null;
        if (identity is not null)
        {
            resolver = new FixedIdentityResolver(identity);
            builder.Services.AddSingleton<IClientIdentityResolver>(resolver);
        }

        // Les tests n'observent jamais les processus réels du poste : la source d'exécutions est
        // remplacée par une source pilotée par le test (aucun événement par défaut).
        processStarts ??= new FakeProcessStartSource(available: false, supported: false);
        builder.Services.AddSingleton<Upline.Security.Protection.Realtime.IProcessStartSource>(processStarts);

        builder.Services.AddUplineAgentCore(options);
        builder.Services.AddUplineModules();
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

    public T Get<T>()
        where T : notnull => Host.Services.GetRequiredService<T>();

    public static ClientIdentity StandardUser { get; } = new("TEST\\user", "S-1-5-21-1-1-1-1001", IsAdministrator: false, IsVerified: true, ProcessId: 1234);

    public static ClientIdentity Administrator { get; } = new("TEST\\admin", "S-1-5-21-1-1-1-500", IsAdministrator: true, IsVerified: true, ProcessId: 4321);
}

/// <summary>Source de démarrages de processus pilotée par les tests (aucun processus réel n'est observé ni arrêté).</summary>
public sealed class FakeProcessStartSource(bool available = true, bool supported = true) : Upline.Security.Protection.Realtime.IProcessStartSource
{
    private Action<Upline.Security.Protection.Realtime.ProcessStartEvent>? _callback;

    public bool IsSupported => supported;

    public bool IsRunning { get; private set; }

    public List<(int ProcessId, string Path)> Terminated { get; } = [];

    public bool TryStart(Action<Upline.Security.Protection.Realtime.ProcessStartEvent> onStart, out string message)
    {
        if (!available)
        {
            message = "Surveillance des exécutions indisponible (hôte de test).";
            return false;
        }

        _callback = onStart;
        IsRunning = true;
        message = "Exécutions surveillées (source de test).";
        return true;
    }

    public void Stop()
    {
        IsRunning = false;
        _callback = null;
    }

    public bool TryTerminate(int processId, string expectedImagePath, out string? error)
    {
        lock (Terminated)
        {
            Terminated.Add((processId, expectedImagePath));
        }

        error = null;
        return true;
    }

    /// <summary>Simule le démarrage d'un processus exécutant <paramref name="imagePath"/>.</summary>
    public void RaiseStart(int processId, string imagePath) =>
        _callback?.Invoke(new Upline.Security.Protection.Realtime.ProcessStartEvent(processId, Path.GetFileName(imagePath), imagePath));

    public void Dispose() => Stop();
}
