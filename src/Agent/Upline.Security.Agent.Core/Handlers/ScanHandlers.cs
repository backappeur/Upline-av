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

/// <summary>schedule.create : ajout d'une analyse planifiée (administrateur).</summary>
public sealed class ScheduleCreateHandler(IEnumerable<ScanScheduler> schedulers) : IRequestHandler
{
    public string Operation => Operations.ScheduleCreate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScheduledScanCreateRequest>();
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var scheduler = schedulers.FirstOrDefault();
        return scheduler is null
            ? HandlerResult.NotAvailable("Planification des analyses", "V2.0")
            : HandlerResult.Ok(await scheduler.CreateAsync(request, cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>schedule.delete : suppression d'une analyse planifiée (administrateur).</summary>
public sealed class ScheduleDeleteHandler(IEnumerable<ScanScheduler> schedulers) : IRequestHandler
{
    public string Operation => Operations.ScheduleDelete;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScheduleIdRequest>();
        var scheduler = schedulers.FirstOrDefault();
        if (scheduler is null)
        {
            return HandlerResult.NotAvailable("Planification des analyses", "V2.0");
        }

        return await scheduler.DeleteAsync(request.Id, cancellationToken).ConfigureAwait(false)
            ? HandlerResult.Ok(request)
            : HandlerResult.Fail(ErrorCodes.NotFound, "Planification introuvable.");
    }
}

/// <summary>exclusions.list : exclusions configurées (lecture).</summary>
public sealed class ExclusionsListHandler(ExclusionService exclusions) : IRequestHandler
{
    public string Operation => Operations.ExclusionsList;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken) =>
        HandlerResult.Ok(await exclusions.ListAsync(cancellationToken).ConfigureAwait(false));
}

/// <summary>exclusions.add : ajout d'une exclusion validée (administrateur, journalisé).</summary>
public sealed class ExclusionsAddHandler(ExclusionService exclusions) : IRequestHandler
{
    public string Operation => Operations.ExclusionsAdd;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ExclusionAddRequest>();
        return HandlerResult.Ok(await exclusions.AddAsync(request, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>exclusions.update : activation / désactivation (administrateur, journalisé).</summary>
public sealed class ExclusionsUpdateHandler(ExclusionService exclusions) : IRequestHandler
{
    public string Operation => Operations.ExclusionsUpdate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ExclusionUpdateRequest>();
        var updated = await exclusions.SetEnabledAsync(request.Id, request.IsEnabled, context.Client.UserName, cancellationToken).ConfigureAwait(false);
        return updated is null ? HandlerResult.Fail(ErrorCodes.NotFound, "Exclusion introuvable.") : HandlerResult.Ok(updated);
    }
}

/// <summary>exclusions.remove : suppression (administrateur, journalisé).</summary>
public sealed class ExclusionsRemoveHandler(ExclusionService exclusions) : IRequestHandler
{
    public string Operation => Operations.ExclusionsRemove;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ExclusionIdRequest>();
        return await exclusions.RemoveAsync(request.Id, context.Client.UserName, cancellationToken).ConfigureAwait(false)
            ? HandlerResult.Ok(request)
            : HandlerResult.Fail(ErrorCodes.NotFound, "Exclusion introuvable.");
    }
}
