using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Updates;

namespace Upline.Security.Agent.Management;

/// <summary>
/// Applique une politique reçue de la console. Chaque directive passe par l'opération locale
/// d'administration correspondante (schedule.update, updates.configure) et donc par ses validations.
/// Un réglage que cette version de l'agent ne sait pas appliquer est signalé « NotSupported » :
/// jamais déclaré appliqué à tort.
/// </summary>
public sealed class PolicyApplier(LocalOperations operations, IClock clock)
{
    public static IReadOnlyList<string> SupportedSettings(LocalOperations operations)
    {
        ArgumentNullException.ThrowIfNull(operations);
        var settings = new List<string>();
        if (operations.IsAvailable(Operations.ScheduleGet) && operations.IsAvailable(Operations.ScheduleUpdate))
        {
            settings.Add(PolicySettings.ScheduledScan);
        }

        if (operations.IsAvailable(Operations.UpdatesGet) && operations.IsAvailable(Operations.UpdatesConfigure))
        {
            settings.Add(PolicySettings.Updates);
        }

        return settings;
    }

    public async Task<PolicyApplicationReport> ApplyAsync(DevicePolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var supported = SupportedSettings(operations);
        var results = new List<PolicyDirectiveResult>();
        foreach (var directive in policy.Directives)
        {
            if (!supported.Contains(directive.Setting))
            {
                results.Add(new PolicyDirectiveResult(directive.Setting, PolicyDirectiveOutcome.NotSupported, "Réglage non pris en charge par cette version de l'agent."));
                continue;
            }

            try
            {
                results.Add(directive.Setting switch
                {
                    PolicySettings.ScheduledScan => await ApplyScheduleAsync(directive, cancellationToken).ConfigureAwait(false),
                    PolicySettings.Updates => await ApplyUpdatesAsync(directive, cancellationToken).ConfigureAwait(false),
                    _ => new PolicyDirectiveResult(directive.Setting, PolicyDirectiveOutcome.NotSupported, null),
                });
            }
            catch (System.Text.Json.JsonException)
            {
                results.Add(new PolicyDirectiveResult(directive.Setting, PolicyDirectiveOutcome.Failed, "Valeur illisible."));
            }
        }

        return new PolicyApplicationReport(policy.PolicyId, policy.Revision, clock.UtcNow, results);
    }

    private async Task<PolicyDirectiveResult> ApplyScheduleAsync(PolicyDirective directive, CancellationToken cancellationToken)
    {
        var value = ManagementJson.Deserialize<ScheduledScanPolicy>(directive.PayloadJson)
            ?? throw new System.Text.Json.JsonException();
        var current = await operations.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, cancellationToken).ConfigureAwait(false);
        var target = current.Value?.FirstOrDefault();
        if (target is null)
        {
            return Failed(directive, current.Message ?? "Aucune planification sur ce poste.");
        }

        var result = await operations.SendRawAsync(
            Operations.ScheduleUpdate,
            new ScheduledScanUpdateRequest(target.Id, value.Frequency, value.Day, value.Time, value.IsEnabled, value.ScanType),
            cancellationToken).ConfigureAwait(false);
        return result.Success
            ? new PolicyDirectiveResult(directive.Setting, PolicyDirectiveOutcome.Applied, null)
            : Failed(directive, result.Message);
    }

    private async Task<PolicyDirectiveResult> ApplyUpdatesAsync(PolicyDirective directive, CancellationToken cancellationToken)
    {
        var value = ManagementJson.Deserialize<UpdatePolicy>(directive.PayloadJson)
            ?? throw new System.Text.Json.JsonException();
        var source = value.Source;
        if (source is null)
        {
            var overview = await operations.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, cancellationToken).ConfigureAwait(false);
            source = overview.Value?.Settings.Source ?? string.Empty;
        }

        var result = await operations.SendRawAsync(
            Operations.UpdatesConfigure,
            new UpdateSettingsDto(source, value.Automatic, value.CheckIntervalHours),
            cancellationToken).ConfigureAwait(false);
        return result.Success
            ? new PolicyDirectiveResult(directive.Setting, PolicyDirectiveOutcome.Applied, null)
            : Failed(directive, result.Message);
    }

    private static PolicyDirectiveResult Failed(PolicyDirective directive, string? message) =>
        new(directive.Setting, PolicyDirectiveOutcome.Failed, Truncate(message ?? "Échec."));

    internal static string Truncate(string value) =>
        value.Length <= ManagementProtocol.MaxMessageLength ? value : value[..ManagementProtocol.MaxMessageLength];
}
