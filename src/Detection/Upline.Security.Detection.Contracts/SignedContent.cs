using Upline.Security.Cryptography;

namespace Upline.Security.Detection.Contracts;

/// <summary>Origine du contenu de détection effectivement chargé.</summary>
public enum ContentOrigin
{
    /// <summary>Copie installée dans ProgramData (éventuellement mise à jour).</summary>
    Installed = 0,

    /// <summary>Base intégrée au produit, réinstallée car absente, plus ancienne ou altérée.</summary>
    Bundled = 1,
}

public sealed record LoadedContent(byte[] Content, string Version, ContentOrigin Origin, string KeyId, string? Warning);

/// <summary>
/// Charge un contenu de détection signé (base de signatures, règles YARA). Un contenu dont la
/// signature est absente, invalide ou émise par une clé inconnue n'est jamais utilisé :
/// la copie intégrée au produit (elle-même vérifiée) est alors réinstallée.
/// </summary>
public static class SignedContentLoader
{
    public const string SignatureExtension = ".sig";

    public static LoadedContent Load(
        string directory,
        string fileName,
        byte[] bundledContent,
        byte[] bundledSignature,
        Func<byte[], string> readVersion)
    {
        ArgumentNullException.ThrowIfNull(bundledContent);
        ArgumentNullException.ThrowIfNull(bundledSignature);
        ArgumentNullException.ThrowIfNull(readVersion);

        if (SignedPackageVerifier.Verify(bundledContent, bundledSignature, out var bundledKey) != PackageVerificationStatus.Valid)
        {
            throw new InvalidDataException($"La copie intégrée de {fileName} n'a pas une signature valide : installation corrompue.");
        }

        var bundledVersion = readVersion(bundledContent);
        var contentPath = Path.Combine(directory, fileName);
        var signaturePath = contentPath + SignatureExtension;
        string? warning = null;

        if (File.Exists(contentPath) && File.Exists(signaturePath))
        {
            var installed = File.ReadAllBytes(contentPath);
            var installedSignature = File.ReadAllBytes(signaturePath);
            var status = SignedPackageVerifier.Verify(installed, installedSignature, out var installedKey);
            if (status == PackageVerificationStatus.Valid)
            {
                var installedVersion = readVersion(installed);
                if (CompareVersions(installedVersion, bundledVersion) >= 0)
                {
                    return new LoadedContent(installed, installedVersion, ContentOrigin.Installed, installedKey!, null);
                }
            }
            else
            {
                warning = $"Copie installée de {fileName} refusée ({status}) : base intégrée réinstallée.";
            }
        }

        Directory.CreateDirectory(directory);
        WriteAtomically(contentPath, bundledContent);
        WriteAtomically(signaturePath, bundledSignature);
        return new LoadedContent(bundledContent, bundledVersion, ContentOrigin.Bundled, bundledKey!, warning);
    }

    /// <summary>Compare deux versions « AAAA.MM.JJ.N » (repli : comparaison ordinale).</summary>
    public static int CompareVersions(string left, string right) =>
        Version.TryParse(left, out var l) && Version.TryParse(right, out var r)
            ? l.CompareTo(r)
            : string.CompareOrdinal(left, right);

    private static void WriteAtomically(string path, byte[] content)
    {
        var temp = path + ".tmp";
        File.WriteAllBytes(temp, content);
        File.Move(temp, path, overwrite: true);
    }
}
