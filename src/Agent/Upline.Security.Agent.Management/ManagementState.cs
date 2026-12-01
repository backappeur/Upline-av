using Upline.Security.Agent.Communication.Server;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Agent.Management;

/// <summary>État courant du raccordement à la console, lu par <c>management.get</c>.</summary>
public sealed class ManagementState
{
    private readonly Lock _gate = new();
    private ManagementStatusDto _current = new(ManagementConnectionState.NotConfigured, null, null, null, null, null, null, null);

    public ManagementStatusDto Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>Applique une transformation et renvoie l'état précédent (pour détecter les changements).</summary>
    public ManagementStatusDto Update(Func<ManagementStatusDto, ManagementStatusDto> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        lock (_gate)
        {
            var previous = _current;
            _current = change(previous);
            return previous;
        }
    }
}

/// <summary>management.get : le poste est-il géré, par quelle console, avec quelle politique.</summary>
public sealed class ManagementGetHandler(ManagementState state) : IRequestHandler
{
    public string Operation => Operations.ManagementGet;

    public Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken) =>
        Task.FromResult(HandlerResult.Ok(state.Current));
}
