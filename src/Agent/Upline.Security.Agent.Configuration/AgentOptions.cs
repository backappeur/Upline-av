using Upline.Security.Common;

namespace Upline.Security.Agent.Configuration;

/// <summary>Options de démarrage de l'agent (section "Upline:Agent" de appsettings.json).</summary>
public sealed class AgentOptions
{
    public const string SectionName = "Upline:Agent";

    /// <summary>Racine des données. Vide = %ProgramData%\UPLINE DIGITAL\UPLINE SECURITY.</summary>
    public string? DataRoot { get; set; }

    public string PipeName { get; set; } = ProductInfo.DefaultPipeName;

    /// <summary>Nombre maximal de clients simultanés sur le Named Pipe.</summary>
    public int MaxPipeConnections { get; set; } = 8;

    /// <summary>Applique les ACL restrictives aux répertoires de données (Windows).</summary>
    public bool HardenDataDirectories { get; set; } = true;

    /// <summary>
    /// Dossiers surveillés par défaut par la protection en temps réel. Null = emplacements à risque
    /// de Windows (profils utilisateurs, ProgramData, Temp de Windows) ; liste vide = aucun (tests).
    /// </summary>
    public IReadOnlyList<string>? RealtimeDefaultRoots { get; set; }

    public UplinePaths ResolvePaths() =>
        new(string.IsNullOrWhiteSpace(DataRoot) ? UplinePaths.DefaultRoot() : DataRoot);

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(PipeName) || PipeName.Length > 128 || PipeName.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')))
        {
            errors.Add("PipeName invalide (lettres, chiffres, '.', '-', '_' ; 128 caractères maximum).");
        }

        if (MaxPipeConnections is < 1 or > 64)
        {
            errors.Add("MaxPipeConnections doit être compris entre 1 et 64.");
        }

        if (!string.IsNullOrWhiteSpace(DataRoot) && !Path.IsPathFullyQualified(DataRoot))
        {
            errors.Add("DataRoot doit être un chemin absolu.");
        }

        return errors;
    }
}
