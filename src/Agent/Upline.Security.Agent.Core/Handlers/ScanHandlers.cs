using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Adapters;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Scanner.Scheduler;

namespace Upline.Security.Agent.Core.Handlers;

/// <summary>scans.list : historique paginé des analyses.</summary>
public sealed class ScansListHandler(ScanReportReader reports) : IRequestHandler
{
    public string Operation => Operations.ScansList;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var page = context.GetPayloadOrDefault(new PageRequest());
        if (!page.IsValid)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, "Pagination invalide.");
        }

        return HandlerResult.Ok(await reports.ListAsync(page.Page, page.PageSize, cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>scans.report : rapport détaillé d'une analyse (fichiers notables et raisons).</summary>
public sealed class ScansReportHandler(ScanReportReader reports) : IRequestHandler
{
    public string Operation => Operations.ScansReport;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScanIdRequest>();
        var report = await reports.GetReportAsync(request.ScanId, cancellationToken).ConfigureAwait(false);
        return report is null
            ? HandlerResult.Fail(ErrorCodes.NotFound, "Analyse introuvable.")
            : HandlerResult.Ok(report);
    }
}

/// <summary>schedule.get : analyses planifiées.</summary>
public sealed class ScheduleGetHandler(IEnumerable<ScanScheduler> schedulers) : IRequestHandler
{
    public string Operation => Operations.ScheduleGet;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var scheduler = schedulers.FirstOrDefault();
        return scheduler is null
            ? HandlerResult.NotAvailable("Planification des analyses", "V2.0")
            : HandlerResult.Ok(await scheduler.ListAsync(cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>schedule.update : modification d'une planification (administrateur).</summary>
public sealed class ScheduleUpdateHandler(IEnumerable<ScanScheduler> schedulers) : IRequestHandler
{
    public string Operation => Operations.ScheduleUpdate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScheduledScanUpdateRequest>();
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var scheduler = schedulers.FirstOrDefault();
        return scheduler is null
            ? HandlerResult.NotAvailable("Planification des analyses", "V2.0")
            : HandlerResult.Ok(await scheduler.UpdateAsync(request, cancellationToken).ConfigureAwait(false));
    }
}
