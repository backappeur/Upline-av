using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace Upline.Security.Licensing;

/// <summary>Identifiant stable et non réversible du poste, utilisé pour lier une licence à une machine.</summary>
public interface IMachineIdentityProvider
{
    /// <summary>Format <c>XXXX-XXXX-XXXX-XXXX-XXXX</c> (hexadécimal majuscule).</summary>
    string GetMachineId();
}

/// <summary>
/// Dérive l'identifiant du MachineGuid de Windows (ou de /etc/machine-id ailleurs) par SHA-256 :
/// l'identifiant communiqué à UPLINE DIGITAL ne révèle pas la valeur d'origine.
/// </summary>
public sealed class MachineIdentityProvider : IMachineIdentityProvider
{
    private readonly Lazy<string> _id = new(Compute);

    public string GetMachineId() => _id.Value;

    public static string Format(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("UPLINE-SECURITY-MACHINE|" + raw.Trim().ToUpperInvariant()));
        var hex = Convert.ToHexString(hash, 0, 10);
        return string.Join('-', Enumerable.Range(0, 5).Select(i => hex.Substring(i * 4, 4)));
    }

    private static string Compute() => Format(ReadRaw());

    private static string ReadRaw()
    {
        try
        {
            if (OperatingSystem.IsWindows() && ReadMachineGuid() is { Length: > 0 } guid)
            {
                return guid;
            }

            if (File.Exists("/etc/machine-id") && File.ReadAllText("/etc/machine-id").Trim() is { Length: > 0 } id)
            {
                return id;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
        }

        return Environment.MachineName;
    }

    [SupportedOSPlatform("windows")]
    private static string? ReadMachineGuid()
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
        return key?.GetValue("MachineGuid") as string;
    }
}

/// <summary>Identifiant imposé (tests).</summary>
public sealed class FixedMachineIdentityProvider(string machineId) : IMachineIdentityProvider
{
    public string GetMachineId() => machineId;
}
