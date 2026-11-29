using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Upline.Security.Agent.Communication.Framing;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Communication.Client;

/// <summary>Erreur renvoyée par le service.</summary>
public sealed class AgentRequestException : Exception
{
    public AgentRequestException()
        : this(ErrorCodes.InternalError, "Erreur du service.")
    {
    }

    public AgentRequestException(string message)
        : this(ErrorCodes.InternalError, message)
    {
    }

    public AgentRequestException(string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = ErrorCodes.InternalError;
    }

    public AgentRequestException(string errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public string ErrorCode { get; }
}

public sealed record AgentClientOptions(string PipeName, TimeSpan RequestTimeout, bool RequireServiceSession)
{
    public static AgentClientOptions Default { get; } = new(ProductInfo.DefaultPipeName, TimeSpan.FromSeconds(15), RequireServiceSession: true);
}

/// <summary>
/// Client Named Pipe utilisé par l'interface WPF. Corrèle les réponses par RequestId,
/// reçoit les notifications du service et ne détient aucun privilège.
/// </summary>
public sealed class AgentPipeClient : IAsyncDisposable
{
    private readonly AgentClientOptions _options;
    private readonly ConcurrentDictionary<Guid, TaskCompletionSource<LocalResponse>> _pending = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private NamedPipeClientStream? _pipe;
    private CancellationTokenSource? _readerCts;
    private Task? _reader;

    public AgentPipeClient(AgentClientOptions options)
    {
        _options = options;
    }

    public event EventHandler<LocalNotification>? NotificationReceived;

    public event EventHandler? Disconnected;

    public bool IsConnected => _pipe?.IsConnected == true;

    public async Task ConnectAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (IsConnected)
        {
            return;
        }

        await DisposeConnectionAsync().ConfigureAwait(false);

        // Identification : le service peut connaître l'identité du client sans pouvoir l'usurper.
        var pipe = new NamedPipeClientStream(
            ".",
            _options.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | (OperatingSystem.IsWindows() ? PipeOptions.None : PipeOptions.CurrentUserOnly),
            TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(timeout, cancellationToken).ConfigureAwait(false);
            VerifyServer(pipe);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        _pipe = pipe;
        _readerCts = new CancellationTokenSource();
        _reader = Task.Run(() => ReadLoopAsync(pipe, _readerCts.Token), CancellationToken.None);
    }

    /// <summary>Envoie une requête et retourne la charge utile désérialisée de la réponse.</summary>
    public async Task<TResponse> SendAsync<TResponse>(string operation, object? payload, CancellationToken cancellationToken)
    {
        var response = await SendRawAsync(operation, payload, cancellationToken).ConfigureAwait(false);
        if (!response.Success)
        {
            throw new AgentRequestException(response.ErrorCode ?? ErrorCodes.InternalError, response.Message ?? "Erreur inconnue.");
        }

        if (response.PayloadJson is null)
        {
            throw new AgentRequestException(ErrorCodes.InvalidPayload, "Réponse sans contenu.");
        }

        return PipeProtocol.Deserialize<TResponse>(response.PayloadJson)
               ?? throw new AgentRequestException(ErrorCodes.InvalidPayload, "Réponse vide.");
    }

    public async Task<LocalResponse> SendRawAsync(string operation, object? payload, CancellationToken cancellationToken)
    {
        var pipe = _pipe;
        if (pipe is null || !pipe.IsConnected)
        {
            throw new IOException("Non connecté au service UPLINE SECURITY.");
        }

        var request = new LocalRequest
        {
            RequestId = Guid.NewGuid(),
            Operation = operation,
            PayloadJson = payload is null ? null : PipeProtocol.Serialize(payload),
        };

        var tcs = new TaskCompletionSource<LocalResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[request.RequestId] = tcs;
        try
        {
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await PipeFraming.WriteAsync(pipe, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }

            return await tcs.Task.WaitAsync(_options.RequestTimeout, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _pending.TryRemove(request.RequestId, out _);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await DisposeConnectionAsync().ConfigureAwait(false);
        _writeLock.Dispose();
    }

    /// <summary>
    /// Windows : vérifie que le serveur tourne dans la session 0 (services), ce qu'un
    /// utilisateur standard ne peut pas obtenir. Empêche un faux serveur de se faire passer pour l'agent.
    /// </summary>
    private void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!OperatingSystem.IsWindows() || !_options.RequireServiceSession)
        {
            return;
        }

        if (!NativeMethods.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
        {
            throw new UnauthorizedAccessException("Impossible d'identifier le processus serveur du pipe.");
        }

        using var process = Process.GetProcessById((int)pid);
        if (process.SessionId != 0)
        {
            throw new UnauthorizedAccessException("Le serveur du pipe n'est pas un service Windows : connexion refusée.");
        }
    }

    private async Task ReadLoopAsync(NamedPipeClientStream pipe, CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var message = await PipeFraming.ReadAsync(pipe, cancellationToken).ConfigureAwait(false);
                switch (message)
                {
                    case null:
                        return;
                    case LocalResponse response when _pending.TryGetValue(response.RequestId, out var tcs):
                        tcs.TrySetResult(response);
                        break;
                    case LocalNotification notification:
                        NotificationReceived?.Invoke(this, notification);
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or PipeProtocolException)
        {
        }
        finally
        {
            foreach (var tcs in _pending.Values)
            {
                tcs.TrySetException(new IOException("Connexion au service perdue."));
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                Disconnected?.Invoke(this, EventArgs.Empty);
            }
        }
    }

    private async Task DisposeConnectionAsync()
    {
        if (_readerCts is not null)
        {
            await _readerCts.CancelAsync().ConfigureAwait(false);
        }

        if (_pipe is not null)
        {
            await _pipe.DisposeAsync().ConfigureAwait(false);
            _pipe = null;
        }

        if (_reader is not null)
        {
            try
            {
                await _reader.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            _reader = null;
        }

        _readerCts?.Dispose();
        _readerCts = null;
    }
}
