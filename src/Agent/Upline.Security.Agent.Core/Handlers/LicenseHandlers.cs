using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Licensing;

namespace Upline.Security.Agent.Core.Handlers;

/// <summary>license.get : état de la licence du poste (tout utilisateur local).</summary>
public sealed class LicenseGetHandler(IEnumerable<ILicenseService> licenses) : IRequestHandler
{
    public string Operation => Operations.LicenseGet;

    public Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        var license = licenses.FirstOrDefault();
        return Task.FromResult(license is null
            ? HandlerResult.NotAvailable("Licences", "V3.0")
            : HandlerResult.Ok(license.GetStatus()));
    }
}

/// <summary>license.activate : vérification et installation d'une clé (administrateur).</summary>
public sealed class LicenseActivateHandler(IEnumerable<ILicenseService> licenses, ModuleHealthMonitor monitor) : IRequestHandler
{
    public string Operation => Operations.LicenseActivate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.GetPayload<LicenseActivateRequest>();
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            return HandlerResult.Fail(ErrorCodes.InvalidPayload, string.Join(" ", errors));
        }

        var license = licenses.FirstOrDefault();
        if (license is null)
        {
            return HandlerResult.NotAvailable("Licences", "V3.0");
        }

        var result = await license.ActivateAsync(request.Key, context.Client.UserName, cancellationToken).ConfigureAwait(false);
        await monitor.ApplyLicenseAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(result);
    }
}

/// <summary>license.deactivate : retrait de la licence du poste (administrateur).</summary>
public sealed class LicenseDeactivateHandler(IEnumerable<ILicenseService> licenses, ModuleHealthMonitor monitor) : IRequestHandler
{
    public string Operation => Operations.LicenseDeactivate;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var license = licenses.FirstOrDefault();
        if (license is null)
        {
            return HandlerResult.NotAvailable("Licences", "V3.0");
        }

        var result = await license.DeactivateAsync(context.Client.UserName, cancellationToken).ConfigureAwait(false);
        await monitor.ApplyLicenseAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(result);
    }
}

/// <summary>license.trial : démarrage de l'essai gratuit, une seule fois par poste (administrateur).</summary>
public sealed class LicenseTrialHandler(IEnumerable<ILicenseService> licenses, ModuleHealthMonitor monitor) : IRequestHandler
{
    public string Operation => Operations.LicenseTrial;

    public async Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var license = licenses.FirstOrDefault();
        if (license is null)
        {
            return HandlerResult.NotAvailable("Licences", "V3.0");
        }

        var result = await license.StartTrialAsync(context.Client.UserName, cancellationToken).ConfigureAwait(false);
        await monitor.ApplyLicenseAsync(cancellationToken).ConfigureAwait(false);
        return HandlerResult.Ok(result);
    }
}
