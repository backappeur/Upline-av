using System.Collections.Concurrent;
using Upline.Security.Agent.Communication.Framing;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Communication.Server;

/// <summary>Diffusion d'événements vers les interfaces connectées.</summary>
public interface INotificationPublisher
{
    Task PublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken);
}

/// <summary>Concentrateur de notifications : découple les émetteurs du serveur de pipe.</summary>
public sealed class NotificationHub : INotificationPublisher
{
    private readonly ConcurrentDictionary<Guid, Func<LocalNotification, CancellationToken, Task>> _sinks = new();

    public int SubscriberCount => _sinks.Count;

    public IDisposable Subscribe(Func<LocalNotification, CancellationToken, Task> sink)
    {
        var id = Guid.NewGuid();
        _sinks[id] = sink;
        return new Subscription(() => _sinks.TryRemove(id, out _));
    }

    public async Task PublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken)
    {
        var notification = new LocalNotification
        {
            NotificationId = Guid.NewGuid(),
            EventType = eventType,
            OccurredAt = DateTime.UtcNow,
            PayloadJson = PipeProtocol.Serialize(payload),
        };

        foreach (var sink in _sinks.Values)
        {
            try
            {
                await sink(notification, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or PipeProtocolException or OperationCanceledException)
            {
                // Client déconnecté : il est retiré à la fermeture de sa connexion.
            }
        }
    }

    private sealed class Subscription(Action dispose) : IDisposable
    {
        private Action? _dispose = dispose;

        public void Dispose() => Interlocked.Exchange(ref _dispose, null)?.Invoke();
    }
}

/// <summary>État observable du serveur de pipe, sans dépendance vers celui-ci.</summary>
public sealed class PipeServerStatus
{
    private int _connected;
    private volatile bool _listening;

    public bool IsListening
    {
        get => _listening;
        internal set => _listening = value;
    }

    public int ConnectedClients => Volatile.Read(ref _connected);

    internal void ClientConnected() => Interlocked.Increment(ref _connected);

    internal void ClientDisconnected() => Interlocked.Decrement(ref _connected);
}
