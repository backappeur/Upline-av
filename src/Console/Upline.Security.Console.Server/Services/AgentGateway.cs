using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Security;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Console.Server.Services;

public enum AgentAuthResult
{
    Ok = 0,
    Unauthorized = 1,
    Revoked = 2,
}

/// <summary>
/// Côté « postes » de la console : inscription, réception des rapports, distribution des politiques
/// et des commandes, réception des résultats.
/// </summary>
public sealed partial class AgentGateway(
    IDbContextFactory<ConsoleDbContext> factory,
    ConsoleOptions options,
    TimeProvider time,
    AuditService audit,
    ILogger<AgentGateway> logger)
{
    private DateTime Now => time.GetUtcNow().UtcDateTime;

    public async Task<EnrollResponse?> EnrollAsync(EnrollRequest request, string? remoteAddress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var tokenHash = Secrets.Hash(request.EnrollmentToken.Trim());
        var token = await db.EnrollmentTokens.FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);
        if (token is null || token.IsRevoked || token.ExpiresAt <= Now || token.Uses >= token.MaxUses)
        {
            LogEnrollRefused(logger, request.MachineName, remoteAddress);
            await audit.WriteAsync("agent", "device.enroll", request.MachineName, "Jeton d'inscription invalide, expiré ou épuisé.", remoteAddress, success: false, cancellationToken);
            return null;
        }

        var secret = Secrets.NewSecret();
        var device = await db.Devices.FirstOrDefaultAsync(d => d.Id == request.DeviceId, cancellationToken);
        var groupId = token.GroupId ?? await db.Groups.Where(g => g.IsDefault).Select(g => (Guid?)g.Id).FirstOrDefaultAsync(cancellationToken);
        if (device is null)
        {
            device = new Device
            {
                Id = request.DeviceId,
                MachineName = request.MachineName.Trim(),
                SecretHash = Secrets.Hash(secret),
                EnrolledAt = Now,
                GroupId = groupId,
            };
            db.Devices.Add(device);
        }
        else
        {
            // Réinscription (agent réinstallé, secret perdu) : nouveau secret, l'ancien devient inutilisable.
            device.SecretHash = Secrets.Hash(secret);
            device.MachineName = request.MachineName.Trim();
            device.IsRevoked = false;
            device.RevokedAt = null;
            device.EnrolledAt = Now;
            device.GroupId ??= groupId;
        }

        device.AgentVersion = request.AgentVersion;
        device.OsName ??= request.OsDescription;
        device.LastAddress = remoteAddress;
        token.Uses++;
        await db.SaveChangesAsync(cancellationToken);

        await audit.WriteAsync("agent", "device.enroll", device.MachineName, $"Inscription avec le jeton « {token.Name} ».", remoteAddress, cancellationToken: cancellationToken);
        return new EnrollResponse(device.Id, secret, options.ConsoleName, options.HeartbeatSeconds);
    }

    public async Task<AgentAuthResult> AuthenticateAsync(Guid deviceId, string? secret, CancellationToken cancellationToken)
    {
        if (deviceId == Guid.Empty || string.IsNullOrEmpty(secret) || secret.Length > 128)
        {
            return AgentAuthResult.Unauthorized;
        }

        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var device = await db.Devices.AsNoTracking().Where(d => d.Id == deviceId).Select(d => new { d.SecretHash, d.IsRevoked }).FirstOrDefaultAsync(cancellationToken);
        if (device is null || !Secrets.HashEquals(device.SecretHash, secret))
        {
            return AgentAuthResult.Unauthorized;
        }

        return device.IsRevoked ? AgentAuthResult.Revoked : AgentAuthResult.Ok;
    }

    public async Task<ReportResponse> ReceiveReportAsync(Guid deviceId, DeviceReport report, string? remoteAddress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(report);
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var device = await db.Devices.Include(d => d.Group).ThenInclude(g => g!.Policy).FirstAsync(d => d.Id == deviceId, cancellationToken);
        var now = Now;

        device.LastSeenAt = now;
        device.LastAddress = remoteAddress;
        device.AgentVersion = Limit(report.AgentVersion, 64);
        device.ReleaseName = Limit(report.ReleaseName, 64);
        device.Edition = Limit(report.Edition, 32);
        device.MachineName = Limit(report.Platform.MachineName, 255);
        device.OsName = Limit(report.Platform.ProductName ?? report.Platform.OsDescription, 255);
        device.OsVersion = Limit(string.Join(' ', new[] { report.Platform.DisplayVersion, report.Platform.BuildNumber is null ? null : "build " + report.Platform.BuildNumber }.Where(s => !string.IsNullOrWhiteSpace(s))), 128);
        device.ProductType = report.Platform.ProductType.ToString();
        device.ProtectionLevel = report.ProtectionLevel;
        device.RealtimeEnabled = report.Components.Any(c => c.Component == Contracts.Protection.ProtectionComponent.RealtimeFileMonitoring && c.IsEnabled);
        device.EngineFault = report.Modules.Any(m => m.Category == Contracts.Modules.ModuleCategory.Detection && m.Status == Contracts.Modules.ModuleStatus.Faulted);
        device.SignaturesVersion = report.DetectionContent?.SignaturesVersion;
        device.SignaturesPublishedAt = report.DetectionContent?.SignaturesPublishedAt;
        device.YaraRulesVersion = report.DetectionContent?.YaraRulesVersion;
        device.ThreatsTotal = Math.Max(0, report.ThreatsTotal);
        device.QuarantineCount = Math.Max(0, report.QuarantineCount);
        device.LastScanAt = report.LastScan?.CompletedAt ?? report.LastScan?.CreatedAt;
        device.LastScanStatus = report.LastScan?.Status.ToString();
        device.ScanRunning = report.ActiveScan is { IsFinished: false };
        device.AppliedPolicyId = report.Policy?.PolicyId;
        device.AppliedPolicyRevision = report.Policy?.Revision;
        device.PolicyHasErrors = report.Policy?.Directives.Any(d => d.Outcome == PolicyDirectiveOutcome.Failed) == true;
        device.LastReportJson = ManagementJson.Serialize(report);

        await UpsertThreatsAsync(db, device.Id, report.RecentThreats, now, cancellationToken);

        // Politique : renvoyée uniquement si le poste n'applique pas déjà la révision courante.
        DevicePolicy? policy = null;
        var assigned = device.Group?.Policy;
        if (assigned is not null && (report.Policy?.PolicyId != assigned.Id || report.Policy.Revision != assigned.Revision))
        {
            policy = PolicyService.ToDevicePolicy(assigned);
        }

        // Commandes : expiration des anciennes, puis remise des commandes en attente.
        var pending = await db.Commands
            .Where(c => c.DeviceId == deviceId && c.Status == ManagementCommandStatus.Pending)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync(cancellationToken);
        var toSend = new List<ManagementCommand>();
        foreach (var command in pending)
        {
            if (command.ExpiresAt <= now)
            {
                command.Status = ManagementCommandStatus.Expired;
                command.CompletedAt = now;
                continue;
            }

            if (toSend.Count >= 20)
            {
                break;
            }

            command.Status = ManagementCommandStatus.Sent;
            command.SentAt = now;
            toSend.Add(new ManagementCommand(command.Id, command.Command, command.CreatedAt, command.ExpiresAt, command.QuarantineItemId));
        }

        await db.SaveChangesAsync(cancellationToken);
        return new ReportResponse(options.HeartbeatSeconds, policy, toSend);
    }

    public async Task<bool> ReceiveCommandResultAsync(Guid deviceId, Guid commandId, CommandResultRequest result, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(result);
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var command = await db.Commands.FirstOrDefaultAsync(c => c.Id == commandId && c.DeviceId == deviceId, cancellationToken);
        if (command is null)
        {
            return false;
        }

        if (command.Status is ManagementCommandStatus.Sent or ManagementCommandStatus.Pending)
        {
            command.Status = result.Success ? ManagementCommandStatus.Succeeded : ManagementCommandStatus.Failed;
            command.CompletedAt = Now;
            command.ResultCode = result.ErrorCode;
            command.ResultMessage = result.Message;
            await db.SaveChangesAsync(cancellationToken);
        }

        return true;
    }

    private static async Task UpsertThreatsAsync(ConsoleDbContext db, Guid deviceId, IReadOnlyList<Contracts.Ipc.Payloads.ThreatSummaryDto> threats, DateTime now, CancellationToken cancellationToken)
    {
        if (threats.Count == 0)
        {
            return;
        }

        var ids = threats.Select(t => t.Id).ToList();
        var existing = await db.Threats.Where(t => t.DeviceId == deviceId && ids.Contains(t.ThreatId)).ToDictionaryAsync(t => t.ThreatId, cancellationToken);
        foreach (var t in threats.Take(ManagementProtocol.MaxReportThreats))
        {
            if (!existing.TryGetValue(t.Id, out var row))
            {
                row = new DeviceThreat { DeviceId = deviceId, ThreatId = t.Id, ThreatName = string.Empty, FilePath = string.Empty, ReceivedAt = now };
                db.Threats.Add(row);
            }

            row.DetectedAt = t.DetectedAt;
            row.ThreatName = Limit(t.ThreatName, 255);
            row.Category = t.Category;
            row.Severity = t.Severity;
            row.Status = t.Status;
            row.FilePath = Limit(t.FilePath, 1024);
            row.ConfidenceScore = Math.Clamp(t.ConfidenceScore, 0, 1);
            row.ActionTaken = Limit(t.ActionTaken, 32);
        }
    }

    private static string Limit(string? value, int max) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= max ? value : value[..max];

    [LoggerMessage(Level = LogLevel.Warning, Message = "Inscription refusée pour {Machine} depuis {Address}")]
    private static partial void LogEnrollRefused(ILogger logger, string machine, string? address);
}
