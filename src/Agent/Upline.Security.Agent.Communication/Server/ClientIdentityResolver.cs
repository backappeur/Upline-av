using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Upline.Security.Agent.Communication.Server;

public interface IClientIdentityResolver
{
    ClientIdentity Resolve(NamedPipeServerStream pipe);
}

/// <summary>
/// Windows : l'identité est lue dans le jeton du processus client, identifié par le noyau
/// (GetNamedPipeClientProcessId). Le service n'usurpe jamais l'identité du client
/// (pas d'ImpersonateNamedPipeClient) : aucun accès fichier ou base ne peut donc
/// s'exécuter sous le jeton du client. « Administrateur » signifie jeton élevé (UAC).
/// Si le processus client ne peut pas être interrogé, le client est traité comme anonyme
/// (aucun droit).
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
        if (!NativeMethods.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            return ClientIdentity.Anonymous;
        }

        using var process = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid)
        {
            return ClientIdentity.Anonymous with { ProcessId = (int)pid };
        }

        if (!NativeMethods.OpenProcessToken(process, NativeMethods.TokenQuery | NativeMethods.TokenDuplicate, out var token))
        {
            token.Dispose();
            return ClientIdentity.Anonymous with { ProcessId = (int)pid };
        }

        using (token)
        {
            using var windowsIdentity = new WindowsIdentity(token.DangerousGetHandle());
            var principal = new WindowsPrincipal(windowsIdentity);
            var isAnonymous = windowsIdentity.IsAnonymous || windowsIdentity.IsGuest;
            return new ClientIdentity(
                windowsIdentity.Name,
                windowsIdentity.User?.Value,
                !isAnonymous && principal.IsInRole(WindowsBuiltInRole.Administrator),
                !isAnonymous && windowsIdentity.IsAuthenticated,
                (int)pid);
        }
    }
}
