using Upline.Security.Agent.Configuration;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Updates;

namespace Upline.Security.Agent.Management;

/// <summary>
/// Construit le rapport envoyé à la console uniquement à partir des opérations locales de lecture
/// (health.get, protection.get, threats.list…) : la console voit exactement ce que voit l'interface locale.
/// </summary>
public sealed class DeviceReportBuilder(LocalOperations operations, ManagementOptions options, IClock clock)
{
    public async Task<DeviceReport> BuildAsync(PolicyApplicationReport? policy, CancellationToken cancellationToken)
    {
        var health = await operations.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken).ConfigureAwait(false);
        if (!health.Success || health.Value is null)
        {
            throw new InvalidOperationException("État local indisponible : " + health.Message);
        }

        var h = health.Value;
        var protection = await operations.SendAsync<ProtectionState>(Operations.ProtectionGet, null, cancellationToken).ConfigureAwait(false);
        var threats = await operations.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(1, ManagementProtocol.MaxReportThreats), cancellationToken).ConfigureAwait(false);
        var quarantine = await operations.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, cancellationToken).ConfigureAwait(false);
        var schedules = await operations.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, cancellationToken).ConfigureAwait(false);
        var updates = await operations.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, cancellationToken).ConfigureAwait(false);

        var platform = h.Platform;
        if (!string.IsNullOrWhiteSpace(options.DeviceName))
        {
            platform = platform with { MachineName = options.DeviceName.Trim() };
        }

        var quarantined = quarantine.Value ?? [];
        var active = quarantined.Where(q => q.Status == QuarantineStatus.Isolated).ToList();
        return new DeviceReport(
            ProtocolVersion: ManagementProtocol.CurrentVersion,
            ReportedAt: clock.UtcNow,
            AgentVersion: h.AgentVersion,
            ReleaseName: h.ReleaseName,
            Edition: h.Edition,
            AgentStartedAt: h.StartedAt,
            Platform: platform,
            ProtectionLevel: h.ProtectionLevel,
            Components: protection.Value?.Components ?? [],
            Modules: h.Modules,
            DetectionContent: h.DetectionContent,
            LastScan: h.LastScan,
            ActiveScan: h.ActiveScan,
            ThreatsTotal: threats.Value?.TotalCount ?? h.ThreatsDetectedTotal,
            RecentThreats: threats.Value?.Items ?? [],
            QuarantineCount: active.Count,
            Quarantine: active.OrderByDescending(q => q.CreatedAt).Take(ManagementProtocol.MaxReportQuarantineItems).ToList(),
            Schedules: schedules.Value ?? [],
            UpdateSettings: updates.Value?.Settings,
            SupportedCommands: CommandExecutor.SupportedCommands(operations),
            SupportedPolicySettings: PolicyApplier.SupportedSettings(operations),
            Policy: policy);
    }
}
