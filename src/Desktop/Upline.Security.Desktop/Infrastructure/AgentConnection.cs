using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Desktop.Infrastructure;

public enum ConnectionState
{
    Connecting,
    Connected,
    Disconnected,
}

/// <summary>
/// Connexion persistante au service : reconnexion automatique, relais des notifications
/// sur le thread de l'interface. L'interface n'a aucun autre accès au système.
/// </summary>
public sealed partial class AgentConnection : ObservableObject, IAsyncDisposable
{
    private readonly AgentClientOptions _options;
    private readonly CancellationTokenSource _cts = new();
    private AgentPipeClient _client;
    private Task? _loop;

    public AgentConnection(AgentClientOptions options)
    {
        _options = options;
        _client = CreateClient();
    }

    public event EventHandler<LocalNotification>? NotificationReceived;

    public event EventHandler? Connected;

    [ObservableProperty]
    public partial ConnectionState State { get; private set; } = ConnectionState.Connecting;

    [ObservableProperty]
    public partial string? LastError { get; private set; }

    public string PipeName => _options.PipeName;

    public void Start() => _loop ??= Task.Run(() => ConnectLoopAsync(_cts.Token));

    public async Task<T> SendAsync<T>(string operation, object? payload = null, CancellationToken cancellationToken = default)
    {
        if (State != ConnectionState.Connected)
        {
            throw new IOException("Service UPLINE SECURITY non connecté.");
        }

        return await _client.SendAsync<T>(operation, payload, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        await _client.DisposeAsync();
        _cts.Dispose();
    }

    private AgentPipeClient CreateClient()
    {
        var client = new AgentPipeClient(_options);
        client.NotificationReceived += (_, n) => OnUi(() => NotificationReceived?.Invoke(this, n));
        client.Disconnected += (_, _) => OnUi(() =>
        {
            State = ConnectionState.Disconnected;
            Start();
        });
        return client;
    }

    private async Task ConnectLoopAsync(CancellationToken cancellationToken)
    {
        var delay = TimeSpan.FromSeconds(1);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                if (_client.IsConnected)
                {
                    break;
                }

                OnUi(() => State = State == ConnectionState.Disconnected ? ConnectionState.Disconnected : ConnectionState.Connecting);
                await _client.ConnectAsync(TimeSpan.FromSeconds(3), cancellationToken);
                OnUi(() =>
                {
                    LastError = null;
                    State = ConnectionState.Connected;
                    Connected?.Invoke(this, EventArgs.Empty);
                });
                break;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                var message = ex.Message;
                OnUi(() =>
                {
                    LastError = message;
                    State = ConnectionState.Disconnected;
                });
                await _client.DisposeAsync();
                _client = CreateClient();
                await Task.Delay(delay, cancellationToken);
                delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 10));
            }
        }

        _loop = null;
    }

    private static void OnUi(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            dispatcher.BeginInvoke(action);
        }
    }
}
