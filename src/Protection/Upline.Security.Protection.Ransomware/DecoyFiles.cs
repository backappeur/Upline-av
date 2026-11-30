using System.Security.Cryptography;

namespace Upline.Security.Protection.Ransomware;

/// <summary>
/// Fichiers leurres (canaris) déposés à la racine de chaque dossier protégé, masqués, avec des noms
/// placés en tête et en fin d'ordre alphabétique pour être atteints tôt par un chiffrement séquentiel.
/// Aucune application légitime n'a de raison de les modifier : y toucher déclenche la réponse immédiatement.
/// </summary>
public sealed class DecoyFiles
{
    public static readonly string[] FileNames =
    [
        "!UPLINE-SECURITY-leurre-ne-pas-modifier.docx",
        "~zz-UPLINE-SECURITY-leurre-ne-pas-modifier.pdf",
    ];

    private readonly HashSet<string> _paths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _paths.Count;
            }
        }
    }

    public bool IsDecoy(string path)
    {
        if (!FileNames.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        lock (_lock)
        {
            return _paths.Contains(path);
        }
    }

    /// <summary>Crée (ou recrée) les leurres dans chaque dossier existant. Retourne les erreurs rencontrées.</summary>
    public IReadOnlyList<string> Deploy(IEnumerable<string> folders)
    {
        var errors = new List<string>();
        foreach (var folder in folders)
        {
            if (!Directory.Exists(folder))
            {
                continue;
            }

            foreach (var name in FileNames)
            {
                var path = Path.Combine(folder, name);
                try
                {
                    if (!File.Exists(path))
                    {
                        File.WriteAllBytes(path, CreateContent(Path.GetExtension(name)));
                    }

                    if (OperatingSystem.IsWindows())
                    {
                        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.Hidden);
                    }

                    lock (_lock)
                    {
                        _paths.Add(Path.GetFullPath(path));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    errors.Add($"{path} : {ex.Message}");
                }
            }
        }

        return errors;
    }

    /// <summary>Retire les leurres (désactivation ou dossier retiré de la liste).</summary>
    public void Remove(Func<string, bool>? predicate = null)
    {
        List<string> targets;
        lock (_lock)
        {
            targets = _paths.Where(p => predicate?.Invoke(p) ?? true).ToList();
            foreach (var path in targets)
            {
                _paths.Remove(path);
            }
        }

        foreach (var path in targets)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Un leurre verrouillé reste en place ; il sera réutilisé au prochain déploiement.
            }
        }
    }

    /// <summary>Contenu crédible : signature du format puis données pseudo-aléatoires.</summary>
    private static byte[] CreateContent(string extension)
    {
        var header = extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)
            ? "%PDF-1.7\n% UPLINE SECURITY - fichier leurre anti-ransomware. Ne pas modifier.\n"u8.ToArray()
            : [0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00];
        var body = RandomNumberGenerator.GetBytes(24 * 1024);
        return [.. header, .. body];
    }
}
