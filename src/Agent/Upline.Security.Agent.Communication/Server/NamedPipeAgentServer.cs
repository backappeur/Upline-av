using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Framing;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Communication.Server;

public sealed record PipeServerOptions(string PipeName, int MaxConnections);

/// <summary>
/// Serveur Named Pipe de l'agent.
/// Windows : ACL restrictive (SYSTEM et Administrateurs : contrôle total ; utilisateurs
/// authentifiés : lecture/écriture ; accès réseau refusé) et première instance exclusive
/// (FirstPipeInstance) pour empêcher l'usurpation du nom du pipe.
/// </summary>
public sealed partial class NamedPipeAgentServer : IAsyncDisposable
{
    private readonly PipeServerOptions _options;
    private readonly RequestDispatcher _dispatcher;
    private readonly IClientIdentityResolver _identityResolver;
    private readonly NotificationHub _hub;
    private readonly PipeServerStatus _status;
    private readonly ILogger<NamedPipeAgentServer> _logger;
    private readonly ConcurrentDictionary<Guid, Connection> _connections = new();
    private readonly List<Task> _listeners = [];
    private CancellationTokenSource? _cts;
    private int _firstInstanceCreated;

    public NamedPipeAgentServer(
        PipeServerOptions options,
        RequestDispatcher dispatcher,
        IClientIdentityResolver identityResolver,
        NotificationHub hub,
        PipeServerStatus status,
        ILogger<NamedPipeAgentServer> logger)
    {
        _options = options;
        _dispatcher = dispatcher;
        _identityResolver = identityResolver;
        _hub = hub;
        _status = status;
        _logger = logger;
    }

    public bool IsListening => _status.IsListening;

    public int ConnectedClients => _connections.Count;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (_cts is not null)
        {
            throw new InvalidOperationException("Serveur déjà démarré.");
        }

        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        // Première instance créée de façon synchrone : si le nom est déjà pris, le démarrage échoue.
        var first = CreatePipe();
        _status.IsListening = true;
        _listeners.Add(Task.Run(() => ListenLoopAsync(first, _cts.Token), CancellationToken.None));
        for (var i = 1; i < _options.MaxConnections; i++)
        {
            _listeners.Add(Task.Run(() => ListenLoopAsync(null, _cts.Token), CancellationToken.None));
        }

        LogStarted(_logger, _options.PipeName, _options.MaxConnections);
        return Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        if (_cts is null)
        {
            return;
        }

        await _cts.CancelAsync().ConfigureAwait(false);
        foreach (var connection in _connections.Values)
        {
            await connection.Pipe.DisposeAsync().ConfigureAwait(false);
        }

        try
        {
            await Task.WhenAll(_listeners).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        _status.IsListening = false;
        _cts.Dispose();
        _cts = null;
        _listeners.Clear();
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private NamedPipeServerStream CreatePipe()
    {
        var first = Interlocked.Exchange(ref _firstInstanceCreated, 1) == 0;
        if (OperatingSystem.IsWindows())
        {
            return CreateWindowsPipe(first);
        }

        // Hors Windows (développement/CI) : socket Unix limitée à l'utilisateur courant.
        return new NamedPipeServerStream(
            _options.PipeName,
            PipeDirection.InOut,
            _options.MaxConnections,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    }

    [SupportedOSPlatform("windows")]
    private NamedPipeServerStream CreateWindowsPipe(bool firstInstance)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));

        var options = PipeOptions.Asynchronous | PipeOptions.WriteThrough;
        if (firstInstance)
        {
            options |= PipeOptions.FirstPipeInstance;
        }

        return NamedPipeServerStreamAcl.Create(
            _options.PipeName,
            PipeDirection.InOut,
            _options.MaxConnections,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            security);
    }

    private async Task ListenLoopAsync(NamedPipeServerStream? initial, CancellationToken cancellationToken)
    {
        var pipe = initial;
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                pipe ??= CreatePipe();
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                var current = pipe;
                pipe = null;
                await HandleConnectionAsync(current, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
            {
                LogListenerError(_logger, ex);
                if (pipe is not null)
                {
                    await pipe.DisposeAsync().ConfigureAwait(false);
                    pipe = null;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(250), CancellationToken.None).ConfigureAwait(false);
            }
        }

        if (pipe is not null)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        var id = Guid.NewGuid();
        await using (pipe.ConfigureAwait(false))
        {
            ClientIdentity client;
            try
            {
                client = _identityResolver.Resolve(pipe);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                LogIdentityFailed(_logger, ex);
                return;
            }

            var connection = new Connection(pipe, client);
            _connections[id] = connection;
            _status.ClientConnected();
            var subscription = _hub.Subscribe(connection.SendAsync);
            LogClientConnected(_logger, client.UserName, client.IsAdministrator, client.ProcessId);

            try
            {
                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    var message = await PipeFraming.ReadAsync(pipe, cancellationToken).ConfigureAwait(false);
                    if (message is null)
                    {
                        break;
                    }

                    if (message is not LocalRequest request)
                    {
                        throw new PipeProtocolException("Seules les requêtes sont acceptées du client.");
                    }

                    var response = await _dispatcher.DispatchAsync(request, client, cancellationToken).ConfigureAwait(false);
                    await connection.SendAsync(response, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (PipeProtocolException ex)
            {
                LogProtocolViolation(_logger, client.UserName, ex.Message);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // Déconnexion du client ou arrêt du service.
            }
            finally
            {
                subscription.Dispose();
                _connections.TryRemove(id, out _);
                _status.ClientDisconnected();
                connection.Dispose();
                LogClientDisconnected(_logger, client.UserName);
            }
        }
    }

    private sealed class Connection(NamedPipeServerStream pipe, ClientIdentity client) : IDisposable
    {
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private volatile bool _disposed;

        public NamedPipeServerStream Pipe { get; } = pipe;

        public ClientIdentity Client { get; } = client;

        public async Task SendAsync(PipeMessage message, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await PipeFraming.WriteAsync(Pipe, message, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public void Dispose()
        {
            _disposed = true;
            _writeLock.Dispose();
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Named Pipe {PipeName} à l'écoute ({MaxConnections} connexions max)")]
    private static partial void LogStarted(ILogger logger, string pipeName, int maxConnections);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client connecté : {User} (admin : {IsAdmin}, PID : {ProcessId})")]
    private static partial void LogClientConnected(ILogger logger, string user, bool isAdmin, int? processId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client déconnecté : {User}")]
    private static partial void LogClientDisconnected(ILogger logger, string user);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Violation du protocole par {User} : {Reason}. Connexion fermée.")]
    private static partial void LogProtocolViolation(ILogger logger, string user, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Identification du client impossible")]
    private static partial void LogIdentityFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Erreur de l'écouteur Named Pipe")]
    private static partial void LogListenerError(ILogger logger, Exception exception);
}
