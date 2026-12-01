using Upline.Security.Console.Server.Data;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Console.Server.Services;

public static class PolicyService
{
    public static DevicePolicy ToDevicePolicy(Policy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var directives = new List<PolicyDirective>();
        if (policy.ScheduledScanJson is not null)
        {
            directives.Add(new PolicyDirective(PolicySettings.ScheduledScan, policy.ScheduledScanJson));
        }

        if (policy.UpdatesJson is not null)
        {
            directives.Add(new PolicyDirective(PolicySettings.Updates, policy.UpdatesJson));
        }

        return new DevicePolicy(policy.Id, policy.Name, policy.Revision, directives);
    }
}

/// <summary>État synthétique d'un poste, calculé par la console à partir de son dernier rapport.</summary>
public enum DeviceHealth
{
    Ok = 0,
    Attention = 1,
    Threat = 2,
    Offline = 3,
    Revoked = 4,
}

/// <summary>Règles de classement des postes. Toutes les raisons sont listées : rien n'est masqué.</summary>
public static class DeviceHealthRules
{
    public const string ReasonOffline = "offline";
    public const string ReasonActiveThreat = "activeThreat";
    public const string ReasonRealtimeOff = "realtimeOff";
    public const string ReasonSignaturesOutdated = "signaturesOutdated";
    public const string ReasonPolicyFailed = "policyFailed";
    public const string ReasonNeverScanned = "neverScanned";
    public const string ReasonEngineFault = "engineFault";

    public static (DeviceHealth Health, IReadOnlyList<string> Reasons) Evaluate(Device device, int activeThreats, ConsoleOptions options, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(options);
        if (device.IsRevoked)
        {
            return (DeviceHealth.Revoked, []);
        }

        var reasons = new List<string>();
        var offline = device.LastSeenAt is null || now - device.LastSeenAt.Value > TimeSpan.FromSeconds(options.HeartbeatSeconds * options.OfflineAfterHeartbeats);
        if (offline)
        {
            reasons.Add(ReasonOffline);
        }

        if (activeThreats > 0)
        {
            reasons.Add(ReasonActiveThreat);
        }

        if (device.EngineFault)
        {
            reasons.Add(ReasonEngineFault);
        }

        if (device.LastSeenAt is not null && !device.RealtimeEnabled)
        {
            reasons.Add(ReasonRealtimeOff);
        }

        if (device.LastSeenAt is not null && (device.SignaturesPublishedAt is null || now - device.SignaturesPublishedAt.Value > TimeSpan.FromDays(options.SignatureMaxAgeDays)))
        {
            reasons.Add(ReasonSignaturesOutdated);
        }

        if (device.PolicyHasErrors)
        {
            reasons.Add(ReasonPolicyFailed);
        }

        if (device.LastSeenAt is not null && device.LastScanAt is null)
        {
            reasons.Add(ReasonNeverScanned);
        }

        var health = offline ? DeviceHealth.Offline
            : activeThreats > 0 || device.EngineFault ? DeviceHealth.Threat
            : reasons.Count > 0 ? DeviceHealth.Attention
            : DeviceHealth.Ok;
        return (health, reasons);
    }

    /// <summary>Menace non traitée : détection confirmée sans aucune action (ni quarantaine, ni suppression, ni décision d'un administrateur).</summary>
    public static bool IsActive(DeviceThreat threat)
    {
        ArgumentNullException.ThrowIfNull(threat);
        return threat.Status == Detection.Contracts.DetectionStatus.Detected && threat.ActionTaken == "None";
    }
}
