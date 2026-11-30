namespace Upline.Security.Contracts.Ipc;

public static class NotificationTypes
{
    public const string AgentStarted = "AgentStarted";
    public const string AgentStopped = "AgentStopped";
    public const string ProtectionStateChanged = "ProtectionStateChanged";
    public const string ScanStarted = "ScanStarted";
    public const string ScanProgressChanged = "ScanProgressChanged";
    public const string ScanCompleted = "ScanCompleted";
    public const string ThreatDetected = "ThreatDetected";
    public const string ThreatQuarantined = "ThreatQuarantined";
    public const string QuarantineRestored = "QuarantineRestored";
    public const string UpdateAvailable = "UpdateAvailable";
    public const string UpdateCompleted = "UpdateCompleted";
    public const string EngineHealthChanged = "EngineHealthChanged";
    public const string ServiceError = "ServiceError";
    public const string RansomwareBlocked = "RansomwareBlocked";

    public static IReadOnlyList<string> All { get; } =
    [
        AgentStarted, AgentStopped, ProtectionStateChanged, ScanStarted, ScanProgressChanged,
        ScanCompleted, ThreatDetected, ThreatQuarantined, QuarantineRestored, UpdateAvailable,
        UpdateCompleted, EngineHealthChanged, ServiceError, RansomwareBlocked,
    ];
}
