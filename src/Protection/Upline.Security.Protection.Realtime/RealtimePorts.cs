using Upline.Security.Contracts.Protection;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Protection.Realtime;

/// <summary>Réglages effectifs de la protection en temps réel, exclusions comprises.</summary>
public sealed record RealtimeSettingsSnapshot(
    RealtimeSettingsDto Settings,
    IReadOnlyList<string> ExcludedPaths,
    IReadOnlyList<string> ExcludedExtensions,
    IReadOnlySet<string> ExcludedHashes,
    long MaxFileSizeBytes)
{
    /// <summary>Taille maximale analysée en temps réel ; au-delà, le fichier relève de l'analyse à la demande.</summary>
    public const long DefaultMaxFileSizeBytes = 128L * 1024 * 1024;

    public static RealtimeSettingsSnapshot Default { get; } =
        new(new RealtimeSettingsDto(), [], [], new HashSet<string>(StringComparer.Ordinal), DefaultMaxFileSizeBytes);
}

/// <summary>Lecture et écriture des réglages (implémentées par l'agent, table AppSettings + Exclusions).</summary>
public interface IRealtimeSettingsStore
{
    Task<RealtimeSettingsSnapshot> GetAsync(CancellationToken cancellationToken);

    Task SaveAsync(RealtimeSettingsDto settings, string changedBy, CancellationToken cancellationToken);
}

/// <summary>Action réellement appliquée à une détection en temps réel.</summary>
public enum RealtimeResponse
{
    /// <summary>Aucune action : soupçon, ou quarantaine automatique désactivée.</summary>
    None = 0,
    Quarantined = 1,
    QuarantineFailed = 2,

    /// <summary>Fichier restauré auparavant par un administrateur malgré la détection : laissé en place.</summary>
    AllowedByAdministrator = 3,
}

/// <summary>Détection enregistrée (lecture pour l'interface).</summary>
public sealed record RealtimeDetectionRecord(
    Guid ThreatId,
    DateTime DetectedAt,
    string FilePath,
    string ThreatName,
    DetectionStatus Status,
    ThreatSeverity Severity,
    string ActionTaken);

/// <summary>Persistance des détections en temps réel (ThreatEvents, source « Realtime »).</summary>
public interface IRealtimeStore
{
    Task<Guid> RecordThreatAsync(FileVerdict verdict, CancellationToken cancellationToken);

    Task SetResponseAsync(Guid threatId, RealtimeResponse response, CancellationToken cancellationToken);

    Task<IReadOnlyList<RealtimeDetectionRecord>> GetRecentAsync(int count, CancellationToken cancellationToken);

    /// <summary>Nombre total de menaces confirmées détectées en temps réel (tout l'historique).</summary>
    Task<int> CountDetectedAsync(CancellationToken cancellationToken);
}

/// <summary>Détection en temps réel, telle que diffusée à l'interface et au journal.</summary>
public sealed record RealtimeThreatEvent(
    Guid ThreatId,
    FileVerdict Verdict,
    RealtimeTrigger Trigger,
    RealtimeResponse Response,
    Guid? QuarantineItemId,
    string? ProcessName,
    bool ProcessTerminated);

/// <summary>Diffusion des événements (notifications Named Pipe, journal d'activité).</summary>
public interface IRealtimeEventSink
{
    Task OnThreatAsync(RealtimeThreatEvent threat, CancellationToken cancellationToken);

    Task OnStateChangedAsync(RealtimeState previous, RealtimeState current, string message, CancellationToken cancellationToken);

    Task OnWarningAsync(string eventType, string message, CancellationToken cancellationToken);
}

/// <summary>Emplacements surveillés par défaut et chemins que la protection ne touche jamais.</summary>
public sealed record RealtimeEnvironment(IReadOnlyList<string> DefaultRoots, IReadOnlyList<string> ProtectedPaths)
{
    /// <summary>Délai de stabilisation : un fichier n'est analysé qu'une fois son écriture terminée.</summary>
    public TimeSpan SettleDelay { get; init; } = TimeSpan.FromMilliseconds(700);

    /// <summary>
    /// Emplacements à risque surveillés par défaut sous Windows : profils utilisateurs (Téléchargements,
    /// Bureau, Documents, AppData, Temp), ProgramData, Public et le dossier Temp de Windows.
    /// </summary>
    public static IReadOnlyList<string> WindowsDefaultRoots()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        var systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string[] roots =
        [
            Path.Combine(systemDrive + Path.DirectorySeparatorChar, "Users"),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            string.IsNullOrEmpty(windows) ? string.Empty : Path.Combine(windows, "Temp"),
        ];
        return roots.Where(r => r.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}

/// <summary>Démarrage de processus observé par la plateforme.</summary>
public sealed record ProcessStartEvent(int ProcessId, string ProcessName, string? ImagePath);

/// <summary>
/// Source des démarrages de processus. Sous Windows : WMI (Win32_ProcessStartTrace). L'analyse a
/// lieu juste après le démarrage : sans pilote noyau, l'exécution ne peut pas être bloquée à l'avance.
/// </summary>
public interface IProcessStartSource : IDisposable
{
    /// <summary>La plateforme permet l'observation des exécutions : son absence rend alors la protection dégradée.</summary>
    bool IsSupported { get; }

    bool IsRunning { get; }

    /// <summary>Démarre l'observation. Renvoie false (avec la raison) si elle est impossible sur ce poste.</summary>
    bool TryStart(Action<ProcessStartEvent> onStart, out string message);

    void Stop();

    /// <summary>Termine le processus, uniquement s'il exécute toujours l'image attendue (protection contre la réutilisation d'identifiant).</summary>
    bool TryTerminate(int processId, string expectedImagePath, out string? error);
}
