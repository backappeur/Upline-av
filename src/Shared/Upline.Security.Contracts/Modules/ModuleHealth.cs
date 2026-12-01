namespace Upline.Security.Contracts.Modules;

public enum ModuleStatus
{
    Unknown = 0,
    Starting = 1,
    Healthy = 2,
    Degraded = 3,

    /// <summary>Module absent ou non implémenté dans cette version.</summary>
    Unavailable = 4,
    Faulted = 5,

    // 6 est réservé à « Disabled » (désactivation par un administrateur, V3.0).

    /// <summary>Module implémenté mais non inclus dans l'édition sous licence du poste : il n'est pas démarré.</summary>
    NotLicensed = 7,
}

public enum ModuleCategory
{
    Core = 0,
    Detection = 1,
    Scanning = 2,
    Protection = 3,
    Platform = 4,
    Updates = 5,
    Data = 6,
    Communication = 7,
}

/// <summary>Santé d'un module à un instant donné (UTC).</summary>
public sealed record ModuleHealth(
    string ModuleId,
    string Version,
    ModuleStatus Status,
    DateTime CheckedAt,
    string Message);
