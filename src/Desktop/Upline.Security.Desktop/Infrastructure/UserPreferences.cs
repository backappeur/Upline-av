using System.IO;
using System.Text.Json;

namespace Upline.Security.Desktop.Infrastructure;

/// <summary>Préférences propres à l'utilisateur (langue), stockées dans %LocalAppData%. Aucune donnée sensible.</summary>
public sealed class UserPreferences
{
    private static readonly string FilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "UPLINE SECURITY",
        "desktop.json");

    public string Language { get; set; } = "fr";

    public static UserPreferences Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var prefs = JsonSerializer.Deserialize<UserPreferences>(File.ReadAllText(FilePath));
                if (prefs is not null && prefs.Language is "fr" or "en")
                {
                    return prefs;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // Fichier illisible : valeurs par défaut.
        }

        return new UserPreferences();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Non bloquant.
        }
    }
}
