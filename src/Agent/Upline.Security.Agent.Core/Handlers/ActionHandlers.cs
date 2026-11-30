using Upline.Security.Agent.Communication.Server;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Contracts.Updates;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Core.Handlers;

// Ces gestionnaires valident et autorisent réellement les requêtes, puis délèguent au
// service concerné. Si ce service n'est pas enregistré (mises à jour, prévues plus tard),
// ils répondent FEATURE_NOT_AVAILABLE : aucune action n'est simulée.

public sealed class ScanStartHandler(IEnumerable<IScanService> scanners) : IRequestHandler
{
    public string Operation => Operations.ScanStart;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScanRequest>();
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var scanner = scanners.FirstOrDefault();
        if (scanner is null)
        {
            return HandlerResult.NotAvailable("Analyse antivirus", "V2.0");
        }

        return HandlerResult.Ok(await scanner.StartAsync(request, context.Client.UserName, ScanOrigin.Manual, cancellationToken).ConfigureAwait(false));
    }
}

public sealed class ScanCancelHandler(IEnumerable<IScanService> scanners) : IRequestHandler
{
    public string Operation => Operations.ScanCancel;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScanIdRequest>();
        var scanner = scanners.FirstOrDefault();
        if (scanner is null)
        {
            return HandlerResult.NotAvailable("Annulation d'analyse", "V2.0");
        }

        return await scanner.CancelAsync(request.ScanId, cancellationToken).ConfigureAwait(false)
            ? HandlerResult.Ok(request)
            : HandlerResult.Fail(ErrorCodes.NotFound, "Analyse introuvable ou déjà terminée.");
    }
}

public sealed class ScanProgressHandler(IEnumerable<IScanService> scanners, IDashboardRepository dashboard) : IRequestHandler
{
    public string Operation => Operations.ScanProgress;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ScanIdRequest>();
        var scanner = scanners.FirstOrDefault();
        if (scanner is not null && await scanner.GetProgressAsync(request.ScanId, cancellationToken).ConfigureAwait(false) is { } live)
        {
            return HandlerResult.Ok(live);
        }

        // Historique en base (analyses terminées).
        var job = await dashboard.GetScanAsync(request.ScanId, cancellationToken).ConfigureAwait(false);
        return job is null
            ? HandlerResult.Fail(ErrorCodes.NotFound, "Analyse introuvable.")
            : HandlerResult.Ok(new ScanProgress(job.Id, job.Status, job.FilesScanned, job.ThreatsFound, job.ErrorsCount, null, job.CompletedAt ?? job.CreatedAt, job.ScanType, job.StartedAt, job.SuspiciousFound, job.BytesScanned));
    }
}

public sealed class QuarantineRestoreHandler(IEnumerable<IQuarantineService> quarantine, INotificationPublisher publisher) : IRequestHandler
{
    public string Operation => Operations.QuarantineRestore;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<QuarantineItemRequest>();
        var service = quarantine.FirstOrDefault();
        if (service is null)
        {
            return HandlerResult.NotAvailable("Restauration de quarantaine", "V2.0");
        }

        var result = await service.RestoreAsync(request.ItemId, context.Client.UserName, request.Force, cancellationToken).ConfigureAwait(false);
        if (result.Succeeded)
        {
            await publisher.PublishAsync(NotificationTypes.QuarantineRestored, result, cancellationToken).ConfigureAwait(false);
        }

        return HandlerResult.Ok(result);
    }
}

public sealed class QuarantineDeleteHandler(IEnumerable<IQuarantineService> quarantine) : IRequestHandler
{
    public string Operation => Operations.QuarantineDelete;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<QuarantineItemRequest>();
        var service = quarantine.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Suppression de quarantaine", "V2.0")
            : HandlerResult.Ok(await service.DeleteAsync(request.ItemId, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}

public sealed class ProtectionUpdateHandler(IEnumerable<IRealtimeProtection> realtime) : IRequestHandler
{
    public string Operation => Operations.ProtectionUpdate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<ProtectionUpdateRequest>();
        if (!Enum.IsDefined(request.Component))
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, "Composant inconnu.");
        }

        // Seule la protection en temps réel (V3.0) est implémentée ; les autres composants restent impossibles à activer.
        var service = realtime.FirstOrDefault();
        if (request.Component != ProtectionComponent.RealtimeFileMonitoring || service is null)
        {
            return HandlerResult.NotAvailable($"Protection {request.Component}", request.Component == ProtectionComponent.RealtimeFileMonitoring ? "V3.0" : "V4.0");
        }

        var current = await service.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(await service.ConfigureAsync(current.Settings with { Enabled = request.Enabled }, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>realtime.get : état réel de la protection en temps réel (dossiers, compteurs, détections récentes).</summary>
public sealed class RealtimeGetHandler(IEnumerable<IRealtimeProtection> realtime) : IRequestHandler
{
    public string Operation => Operations.RealtimeGet;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var service = realtime.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Protection en temps réel", "V3.0")
            : HandlerResult.Ok(await service.GetStatusAsync(cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>realtime.configure : activation et options de la protection en temps réel (administrateur).</summary>
public sealed class RealtimeConfigureHandler(IEnumerable<IRealtimeProtection> realtime) : IRequestHandler
{
    public string Operation => Operations.RealtimeConfigure;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<RealtimeSettingsDto>();
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var service = realtime.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Protection en temps réel", "V3.0")
            : HandlerResult.Ok(await service.ConfigureAsync(request, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}

public sealed class UpdatesCheckHandler(IEnumerable<IUpdateService> updates) : IRequestHandler
{
    public string Operation => Operations.UpdatesCheck;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var service = updates.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Mises à jour", "V2.1")
            : HandlerResult.Ok(await service.CheckAsync(cancellationToken).ConfigureAwait(false));
    }
}

public sealed class UpdatesApplyHandler(IEnumerable<IUpdateService> updates) : IRequestHandler
{
    public string Operation => Operations.UpdatesApply;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<UpdateApplyRequest>();
        var service = updates.FirstOrDefault();
        if (request.UpdateId == Guid.Empty)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, "Identifiant de mise à jour manquant.");
        }

        return service is null
            ? HandlerResult.NotAvailable("Installation de mises à jour", "V2.1")
            : HandlerResult.Ok(await service.ApplyAsync(request.UpdateId, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}

public sealed class UpdatesGetHandler(IEnumerable<IUpdateService> updates) : IRequestHandler
{
    public string Operation => Operations.UpdatesGet;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var service = updates.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Mises à jour", "V2.1")
            : HandlerResult.Ok(await service.GetOverviewAsync(cancellationToken).ConfigureAwait(false));
    }
}

public sealed class UpdatesConfigureHandler(IEnumerable<IUpdateService> updates) : IRequestHandler
{
    public string Operation => Operations.UpdatesConfigure;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<UpdateSettingsDto>();
        var service = updates.FirstOrDefault();
        return service is null
            ? HandlerResult.NotAvailable("Configuration des mises à jour", "V2.1")
            : HandlerResult.Ok(await service.ConfigureAsync(request, context.Client.UserName, cancellationToken).ConfigureAwait(false));
    }
}
