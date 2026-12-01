using Upline.Security.Agent.Communication.Server;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Management;

/// <summary>
/// Exécute des opérations locales de la liste blanche au nom de la console, par le même
/// <see cref="RequestDispatcher"/> que l'interface : mêmes validations, mêmes gestionnaires et
/// même trace d'audit (l'utilisateur enregistré est « console:&lt;nom de la console&gt; »).
/// </summary>
public sealed class LocalOperations(RequestDispatcher dispatcher, ManagementState state)
{
    public bool IsAvailable(string operation) => dispatcher.RegisteredOperations.Contains(operation);

    public async Task<LocalOperationResult<T>> SendAsync<T>(string operation, object? payload, CancellationToken cancellationToken)
        where T : class
    {
        var response = await SendRawAsync(operation, payload, cancellationToken).ConfigureAwait(false);
        if (!response.Success)
        {
            return new LocalOperationResult<T>(false, null, response.ErrorCode, response.Message);
        }

        var value = response.PayloadJson is null ? null : PipeProtocol.Deserialize<T>(response.PayloadJson);
        return new LocalOperationResult<T>(true, value, null, response.Message);
    }

    public Task<LocalResponse> SendRawAsync(string operation, object? payload, CancellationToken cancellationToken)
    {
        var request = new LocalRequest
        {
            RequestId = Guid.NewGuid(),
            Operation = operation,
            PayloadJson = payload is null ? null : PipeProtocol.Serialize(payload),
        };

        return dispatcher.DispatchAsync(request, ConsoleIdentity(), cancellationToken);
    }

    private ClientIdentity ConsoleIdentity()
    {
        var name = state.Current.ConsoleName;
        var label = "console:" + (string.IsNullOrWhiteSpace(name) ? "UPLINE" : name);
        return new ClientIdentity(label.Length > 96 ? label[..96] : label, Sid: null, IsAdministrator: true, IsVerified: true, ProcessId: null);
    }
}

public sealed record LocalOperationResult<T>(bool Success, T? Value, string? ErrorCode, string? Message)
    where T : class;
