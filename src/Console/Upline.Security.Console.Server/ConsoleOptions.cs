namespace Upline.Security.Console.Server;

/// <summary>Options de la console (section "Upline:Console").</summary>
public sealed class ConsoleOptions
{
    public const string SectionName = "Upline:Console";

    /// <summary>Nom affiché aux postes et dans l'interface.</summary>
    public string ConsoleName { get; set; } = "UPLINE Console";

    /// <summary>Racine des données. Vide = %ProgramData%\UPLINE DIGITAL\UPLINE SECURITY Console.</summary>
    public string? DataRoot { get; set; }

    /// <summary>Intervalle de rapport demandé aux postes.</summary>
    public int HeartbeatSeconds { get; set; } = 60;

    /// <summary>Un poste est « hors ligne » au-delà de ce nombre d'intervalles sans rapport.</summary>
    public int OfflineAfterHeartbeats { get; set; } = 3;

    /// <summary>Durée de validité d'une commande non récupérée par le poste.</summary>
    public int CommandLifetimeHours { get; set; } = 24;

    /// <summary>Âge maximal des signatures avant qu'un poste soit signalé « bases obsolètes ».</summary>
    public int SignatureMaxAgeDays { get; set; } = 7;

    /// <summary>Durée d'une session d'administration (glissante).</summary>
    public int SessionMinutes { get; set; } = 60;

    /// <summary>Durée de conservation de l'historique (menaces, commandes, audit).</summary>
    public int RetentionDays { get; set; } = 180;

    public string ResolveDataRoot() =>
        string.IsNullOrWhiteSpace(DataRoot)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UPLINE DIGITAL", "UPLINE SECURITY Console")
            : DataRoot;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(ConsoleName) || ConsoleName.Length > 64)
        {
            errors.Add("ConsoleName : 1 à 64 caractères.");
        }

        if (!string.IsNullOrWhiteSpace(DataRoot) && !Path.IsPathFullyQualified(DataRoot))
        {
            errors.Add("DataRoot doit être un chemin absolu.");
        }

        if (HeartbeatSeconds is < Contracts.Management.ManagementProtocol.MinHeartbeatSeconds or > Contracts.Management.ManagementProtocol.MaxHeartbeatSeconds)
        {
            errors.Add("HeartbeatSeconds hors limites (15 à 3600).");
        }

        if (OfflineAfterHeartbeats is < 2 or > 100 || CommandLifetimeHours is < 1 or > 720 || SignatureMaxAgeDays is < 1 or > 365 ||
            SessionMinutes is < 5 or > 1440 || RetentionDays is < 7 or > 3650)
        {
            errors.Add("Valeurs de durée hors limites.");
        }

        return errors;
    }
}
