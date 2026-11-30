using Upline.Security.Contracts.Protection;

namespace Upline.Security.Protection.Ransomware;

public enum FileActivityKind
{
    /// <summary>Écriture dans un fichier existant ou nouvellement créé.</summary>
    Written = 0,
    Renamed = 1,
    Deleted = 2,

    /// <summary>Création d'un nouveau fichier.</summary>
    Created = 3,
}

/// <summary>Opération sur un fichier attribuée au processus qui l'a émise.</summary>
/// <param name="Path">Chemin Win32 (C:\…). Pour un renommage : l'ancien chemin s'il est connu.</param>
/// <param name="NewPath">Pour un renommage : le nouveau chemin.</param>
public sealed record FileActivityEvent(int ProcessId, FileActivityKind Kind, string Path, string? NewPath, DateTime Timestamp);

/// <summary>
/// Source d'événements fichiers attribués à un processus. Sous Windows : session ETW temps réel sur
/// le fournisseur noyau Microsoft-Windows-Kernel-File (nécessite le compte SYSTEM ou administrateur).
/// </summary>
public interface IFileActivitySource : IDisposable
{
    /// <summary>Démarre la surveillance ; lève une exception si elle est impossible (plateforme, droits).</summary>
    void Start(Func<string, bool> isInScope, Action<FileActivityEvent> onEvent);

    void Stop();

    /// <summary>Faux si la plateforme ne permet pas cette surveillance (hors Windows).</summary>
    bool IsSupported { get; }

    bool IsRunning { get; }

    /// <summary>Nombre d'événements perdus (tampons ETW saturés).</summary>
    long LostEvents { get; }
}

/// <summary>Identité d'un processus observé.</summary>
public sealed record ProcessIdentity(int ProcessId, string Name, string? ImagePath);

/// <summary>Contrôle des processus (suspension, arrêt) : implémentation Windows uniquement.</summary>
public interface IProcessController
{
    ProcessIdentity? Describe(int processId);

    /// <summary>Gèle immédiatement tous les threads du processus pour stopper le chiffrement.</summary>
    bool Suspend(int processId);

    /// <summary>Arrête le processus et ses descendants.</summary>
    bool Terminate(int processId);
}

/// <summary>Persistance des paramètres du bouclier (table AppSettings, modifications auditées).</summary>
public interface IRansomwareSettingsStore
{
    /// <summary>Paramètres enregistrés, ou null s'ils n'ont jamais été définis (premier démarrage).</summary>
    Task<RansomwareSettingsDto?> GetAsync(CancellationToken cancellationToken);

    Task SaveAsync(RansomwareSettingsDto settings, string changedBy, CancellationToken cancellationToken);
}

/// <summary>Enregistre un incident (menace, événement de sécurité, journal, notification).</summary>
public interface IRansomwareIncidentSink
{
    Task RecordAsync(RansomwareIncidentDto incident, string? executableSha256, Guid? quarantineItemId, CancellationToken cancellationToken);

    Task<IReadOnlyList<RansomwareIncidentDto>> ListAsync(int max, CancellationToken cancellationToken);
}

/// <summary>Chemins internes du bouclier.</summary>
/// <param name="ExcludedRoots">Répertoires du produit, jamais surveillés.</param>
/// <param name="SessionName">Nom de la session ETW (unique par instance de l'agent).</param>
/// <param name="SuggestedFoldersProvider">Dossiers proposés par défaut (documents des profils utilisateurs).</param>
public sealed record RansomwareEnvironment(IReadOnlyList<string> ExcludedRoots, string SessionName, Func<IReadOnlyList<string>> SuggestedFoldersProvider);
