using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Upline.Security.Agent.Communication.Server;

public interface IClientIdentityResolver
{
    ClientIdentity Resolve(NamedPipeServerStream pipe);
}

/// <summary>
/// Windows : identité lue dans le jeton du client (niveau Identification, aucune
/// usurpation possible) ; "administrateur" signifie jeton élevé (UAC).
/// Hors Windows (développement/CI) : la socket est restreinte à l'utilisateur courant
/// (PipeOptions.CurrentUserOnly) et le client n'est jamais administrateur.
/// </summary>
public sealed class PipeClientIdentityResolver : IClientIdentityResolver
{
    public ClientIdentity Resolve(NamedPipeServerStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        return OperatingSystem.IsWindows() ? ResolveWindows(pipe) : new ClientIdentity(Environment.UserName, null, false, true, null);
    }

    [SupportedOSPlatform("windows")]
    private static ClientIdentity ResolveWindows(NamedPipeServerStream pipe)
    {
        int? processId = NativeMethods.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid) ? (int)pid : null;
        ClientIdentity? identity = null;

        pipe.RunAsClient(() =>
        {
            using var windowsIdentity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            var principal = new WindowsPrincipal(windowsIdentity);
            var isAnonymous = windowsIdentity.IsAnonymous || windowsIdentity.IsGuest;
            identity = new ClientIdentity(
                windowsIdentity.Name,
                windowsIdentity.User?.Value,
                !isAnonymous && principal.IsInRole(WindowsBuiltInRole.Administrator),
                !isAnonymous && windowsIdentity.IsAuthenticated,
                processId);
        });

        return identity ?? ClientIdentity.Anonymous;
    }
}
