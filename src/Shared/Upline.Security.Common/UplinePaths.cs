namespace Upline.Security.Common;

/// <summary>
/// Disposition des répertoires de données.
/// Windows : %ProgramData%\UPLINE DIGITAL\UPLINE SECURITY\{Data,Config,Quarantine,Signatures,Updates,Logs}.
/// Les binaires restent dans Program Files et ne sont jamais écrits par le service.
/// </summary>
public sealed class UplinePaths
{
    public UplinePaths(string root)
    {
        Root = Path.GetFullPath(Guard.NotNullOrWhiteSpace(root));
    }

    public string Root { get; }

    public string Data => Path.Combine(Root, "Data");

    public string Config => Path.Combine(Root, "Config");

    public string Quarantine => Path.Combine(Root, "Quarantine");

    public string Signatures => Path.Combine(Root, "Signatures");

    public string Updates => Path.Combine(Root, "Updates");

    public string Logs => Path.Combine(Root, "Logs");

    public string DatabaseFile => Path.Combine(Data, "upline-security.db");

    public IReadOnlyList<string> AllDirectories => [Root, Data, Config, Quarantine, Signatures, Updates, Logs];

    /// <summary>Racine par défaut selon la plateforme (ProgramData sous Windows).</summary>
    public static string DefaultRoot()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                ProductInfo.Publisher,
                ProductInfo.ProductName);
        }

        // Environnement de développement / CI non Windows.
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "upline-security");
    }
}
