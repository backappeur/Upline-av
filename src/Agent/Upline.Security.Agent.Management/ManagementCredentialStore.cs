using System.Security.Cryptography;
using System.Text.Json;
using Upline.Security.Common;

namespace Upline.Security.Agent.Management;

/// <summary>Identité du poste auprès d'une console, obtenue à l'inscription.</summary>
public sealed record ManagementCredentials(
    string ServerUrl,
    Guid DeviceId,
    string DeviceSecret,
    string ConsoleName,
    DateTime EnrolledAt);

/// <summary>
/// Conserve le secret du poste dans <c>Config\management.dat</c> (répertoire réservé à SYSTEM et aux
/// administrateurs). Sous Windows le contenu est en plus chiffré par DPAPI (portée machine) :
/// une copie du fichier sur un autre poste est inutilisable.
/// </summary>
public sealed class ManagementCredentialStore(UplinePaths paths)
{
    private static readonly byte[] Entropy = "UPLINE SECURITY management v1"u8.ToArray();
    private readonly Lock _gate = new();

    public string FilePath => Path.Combine(paths.Config, "management.dat");

    public ManagementCredentials? Load()
    {
        lock (_gate)
        {
            if (!File.Exists(FilePath))
            {
                return null;
            }

            try
            {
                var bytes = Unprotect(File.ReadAllBytes(FilePath));
                return JsonSerializer.Deserialize<ManagementCredentials>(bytes);
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
            {
                // Fichier illisible (copié d'un autre poste, corrompu) : une nouvelle inscription sera nécessaire.
                return null;
            }
        }
    }

    public void Save(ManagementCredentials credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        lock (_gate)
        {
            Directory.CreateDirectory(paths.Config);
            var bytes = Protect(JsonSerializer.SerializeToUtf8Bytes(credentials));
            var temp = FilePath + ".tmp";
            File.WriteAllBytes(temp, bytes);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(temp, FilePath, overwrite: true);
        }
    }

    public void Delete()
    {
        lock (_gate)
        {
            if (File.Exists(FilePath))
            {
                File.Delete(FilePath);
            }
        }
    }

    private static byte[] Protect(byte[] data) =>
        OperatingSystem.IsWindows()
            ? ProtectedData.Protect(data, Entropy, DataProtectionScope.LocalMachine)
            : [.. "PLAIN:"u8, .. data];

    private static byte[] Unprotect(byte[] data)
    {
        if (OperatingSystem.IsWindows())
        {
            return ProtectedData.Unprotect(data, Entropy, DataProtectionScope.LocalMachine);
        }

        var prefix = "PLAIN:"u8;
        if (!data.AsSpan().StartsWith(prefix))
        {
            throw new CryptographicException("Format inconnu.");
        }

        return data[prefix.Length..];
    }
}
