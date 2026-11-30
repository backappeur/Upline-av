namespace Upline.Security.Protection.Ransomware;

/// <summary>Dossiers proposés par défaut : documents personnels de chaque profil utilisateur.</summary>
public static class RansomwareDefaults
{
    private static readonly string[] ExcludedProfiles = ["Public", "Default", "Default User", "All Users", "defaultuser0", "WDAGUtilityAccount"];

    private static readonly string[] PersonalFolders =
    [
        "Documents", "Desktop", "Pictures", "Videos", "Music",
        Path.Combine("OneDrive", "Documents"), Path.Combine("OneDrive", "Desktop"), Path.Combine("OneDrive", "Pictures"),
    ];

    public static IReadOnlyList<string> SuggestedFolders()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        var result = new List<string>();
        try
        {
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var users = Path.Combine(Path.GetPathRoot(windows) ?? @"C:\", "Users");
            if (!Directory.Exists(users))
            {
                return result;
            }

            foreach (var profile in Directory.EnumerateDirectories(users).Order(StringComparer.OrdinalIgnoreCase))
            {
                if (ExcludedProfiles.Contains(Path.GetFileName(profile), StringComparer.OrdinalIgnoreCase)
                    || (File.GetAttributes(profile) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                foreach (var folder in PersonalFolders)
                {
                    var path = Path.Combine(profile, folder);
                    if (Directory.Exists(path) && result.Count < Contracts.Protection.RansomwareSettingsDto.MaxFolders)
                    {
                        result.Add(path);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Profils illisibles : on propose ce qui a pu être énuméré.
        }

        return result;
    }
}
