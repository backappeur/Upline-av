using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Upline.Security.Platform.Windows;

/// <summary>
/// Applique des ACL restrictives aux répertoires de données de ProgramData :
/// héritage coupé, contrôle total pour SYSTEM et Administrateurs uniquement.
/// Les utilisateurs standard passent exclusivement par le Named Pipe du service.
/// </summary>
public static class DirectoryHardening
{
    [SupportedOSPlatform("windows")]
    public static DirectorySecurity CreateRestrictedSecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[]
                 {
                     new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                 })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
        }

        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        return security;
    }

    /// <summary>Crée les répertoires si besoin et applique les ACL (Windows uniquement).</summary>
    public static void EnsureDirectories(IEnumerable<string> directories, bool applyAcl)
    {
        foreach (var directory in directories)
        {
            var info = Directory.CreateDirectory(directory);
            if (applyAcl && OperatingSystem.IsWindows())
            {
                info.SetAccessControl(CreateRestrictedSecurity());
            }
        }
    }
}
