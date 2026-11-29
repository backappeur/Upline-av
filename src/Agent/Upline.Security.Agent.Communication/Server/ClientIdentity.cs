namespace Upline.Security.Agent.Communication.Server;

/// <summary>Identité du client, établie par le service à partir du jeton Windows du pipe.</summary>
public sealed record ClientIdentity(
    string UserName,
    string? Sid,
    bool IsAdministrator,
    bool IsVerified,
    int? ProcessId)
{
    public static ClientIdentity Anonymous { get; } = new("anonymous", null, false, false, null);
}
