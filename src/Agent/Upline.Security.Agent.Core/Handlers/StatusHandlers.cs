using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Agent.Core.Runtime;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Platform;
using Upline.Security.Data.Models;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Handlers;

/// <summary>health.get : état complet et réel de l'agent pour le tableau de bord.</summary>
public sealed class HealthGetHandler(
    AgentRuntime runtime,
    ModuleHealthMonitor monitor,
    IPlatformInfoProvider platform,
    IDatabaseHealthProbe database,
    IDashboardRepository dashboard,
    IActivityLogRepository activity,
    IEnumerable<Detection.Contracts.IDetectionContentProvider> content,
    IEnumerable<Contracts.Scanning.IScanService> scanners,
    IClock clock,
    IEnumerable<Contracts.Licensing.ILicenseService> licenses) : IRequestHandler
{
    public string Operation => Operations.HealthGet;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var modules = await monitor.CheckAllAsync(cancellationToken).ConfigureAwait(false);
        var db = await database.ProbeAsync(cancellationToken).ConfigureAwait(false);

        LastScanSummary? lastScan = null;
        string? signatures = null;
        var threats = 0;
        IReadOnlyList<ActivityLogEntryDto> recent = [];
        if (db.IsAvailable)
        {
            var scan = await dashboard.GetLastScanAsync(cancellationToken).ConfigureAwait(false);
            lastScan = scan is null ? null : new LastScanSummary(scan.Id, scan.ScanType, scan.Status, scan.CreatedAt, scan.CompletedAt, scan.FilesScanned, scan.ThreatsFound);
            signatures = (await dashboard.GetActiveSignatureVersionAsync(cancellationToken).ConfigureAwait(false))?.Version;
            threats = await dashboard.CountThreatsAsync(cancellationToken).ConfigureAwait(false);
            recent = (await activity.GetRecentAsync(10, cancellationToken).ConfigureAwait(false)).Select(Mapping.ToDto).ToList();
        }

        var info = content.FirstOrDefault()?.GetContentInfo();
        var detection = info is null ? null : new DetectionContentDto(info.SignaturesVersion, info.SignatureCount, info.SignaturesPublishedAt, info.YaraRulesVersion, info.YaraRuleCount);
        signatures ??= info?.SignaturesVersion;

        var license = licenses.FirstOrDefault()?.GetStatus();
        var report = new HealthReport(
            AgentVersion: ProductInfo.Version.ToString(3),
            ReleaseName: ProductInfo.ReleaseName,
            Edition: license is null ? ProductInfo.Edition : Contracts.Licensing.EditionCatalog.NameOf(license.EffectiveEdition),
            ProtocolVersion: PipeProtocol.CurrentVersion,
            StartedAt: runtime.StartedAt,
            CheckedAt: clock.UtcNow,
            Platform: platform.GetPlatformInfo(),
            Database: new DatabaseHealth(db.IsAvailable, db.LastMigration, db.PendingMigrations, db.Message),
            Modules: modules,
            ProtectionLevel: ProtectionStateCalculator.Compute(modules).Level,
            SignaturesVersion: signatures,
            LastScan: lastScan,
            ThreatsDetectedTotal: threats,
            RecentActivity: recent,
            Client: new ClientSession(context.Client.UserName, context.Client.IsAdministrator, context.Client.IsVerified),
            DetectionContent: detection,
            ActiveScan: scanners.FirstOrDefault()?.Current,
            License: license);

        return HandlerResult.Ok(report);
    }
}

/// <summary>protection.get : état réel de chaque composant de protection.</summary>
public sealed class ProtectionGetHandler(ModuleHealthMonitor monitor) : IRequestHandler
{
    public string Operation => Operations.ProtectionGet;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var modules = await monitor.CheckAllAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(ProtectionStateCalculator.Compute(modules));
    }
}

/// <summary>logs.query : journal d'activité filtré et paginé.</summary>
public sealed class LogsQueryHandler(IActivityLogRepository activity) : IRequestHandler
{
    public string Operation => Operations.LogsQuery;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayloadOrDefault(new LogsQueryRequest());
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var (items, total) = await activity.QueryAsync(
            new ActivityLogQuery(
                request.FromUtc?.ToUniversalTime(),
                request.ToUtc?.ToUniversalTime(),
                request.Category,
                request.MinimumLevel,
                request.Search,
                request.Page,
                request.PageSize),
            cancellationToken).ConfigureAwait(false);

        return HandlerResult.Ok(new PagedResult<ActivityLogEntryDto>(items.Select(Mapping.ToDto).ToList(), total, request.Page, request.PageSize));
    }
}

/// <summary>threats.list : historique réel des menaces enregistrées.</summary>
public sealed class ThreatsListHandler(IDashboardRepository dashboard) : IRequestHandler
{
    public string Operation => Operations.ThreatsList;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var page = context.GetPayloadOrDefault(new PageRequest());
        if (!page.IsValid)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, "Pagination invalide.");
        }

        var (items, total) = await dashboard.GetThreatsAsync(page.Page, page.PageSize, cancellationToken).ConfigureAwait(false);
        var dtos = items.Select(t => new ThreatSummaryDto(t.Id, t.DetectedAt, t.ThreatName, t.Category, t.Severity, t.Status, t.FilePath, t.ConfidenceScore, t.ActionTaken.ToString())).ToList();
        return HandlerResult.Ok(new PagedResult<ThreatSummaryDto>(dtos, total, page.Page, page.PageSize));
    }
}

/// <summary>quarantine.list : métadonnées uniquement, jamais les fichiers.</summary>
public sealed class QuarantineListHandler(IDashboardRepository dashboard) : IRequestHandler
{
    public string Operation => Operations.QuarantineList;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var items = await dashboard.GetQuarantineItemsAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(items.Select(i => new Contracts.Quarantine.QuarantineItem(i.Id, i.OriginalPath, i.Sha256, i.ThreatName, i.Status, i.CreatedAt, i.FileSize, i.UpdatedAt)).ToList());
    }
}

internal static class Mapping
{
    public static ActivityLogEntryDto ToDto(ActivityLog log) =>
        new(log.Id, log.Timestamp, log.Level, log.Category, log.EventType, log.Message, log.Source);
}
