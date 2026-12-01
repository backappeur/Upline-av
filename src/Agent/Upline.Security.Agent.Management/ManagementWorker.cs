using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Agent.Management;

/// <summary>
/// Raccordement à la console : inscription (une fois), puis rapport périodique. La réponse de la
/// console porte la politique à appliquer et les commandes en attente ; leurs résultats sont renvoyés
/// aussitôt. Sans console configurée, ce service ne fait rien et n'ouvre aucune connexion.
/// </summary>
public sealed partial class ManagementWorker(
    ManagementOptions options,
    ManagementState state,
    ManagementCredentialStore store,
    IManagementTransport transport,
    DeviceReportBuilder reports,
    PolicyApplier policies,
    CommandExecutor commands,
    IActivityJournal journal,
    IClock clock,
    ILogger<ManagementWorker> logger) : BackgroundService
{
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan RejectedRetry = TimeSpan.FromHours(1);
    private static readonly TimeSpan FollowUpDelay = TimeSpan.FromSeconds(3);

    private readonly SemaphoreSlim _wake = new(0, 1);
    private PolicyApplicationReport? _lastPolicy;
    private int _failures;

    /// <summary>Déclenché après chaque échange réussi.</summary>
    public event EventHandler? Exchanged;

    /// <summary>Avance le prochain échange (sans attendre la fin de l'intervalle).</summary>
    public void ExchangeNow()
    {
        try
        {
            _wake.Release();
        }
        catch (SemaphoreFullException)
        {
            // Un réveil est déjà en attente.
        }
    }

    public override void Dispose()
    {
        _wake.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.IsConfigured)
        {
            state.Update(_ => new ManagementStatusDto(ManagementConnectionState.NotConfigured, null, null, null, null, null, null, null));
            return;
        }

        var server = new Uri(options.ServerUrl!, UriKind.Absolute);
        state.Update(s => s with { State = ManagementConnectionState.Enrolling, ServerUrl = server.ToString() });

        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan delay;
            try
            {
                delay = await ExchangeAsync(server, stoppingToken).ConfigureAwait(false);
                _failures = 0;
                Exchanged?.Invoke(this, EventArgs.Empty);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (ManagementRejectedException ex)
            {
                await SetStateAsync(ManagementConnectionState.Rejected, ex.Message, LogLevelKind.Warning, stoppingToken).ConfigureAwait(false);
                delay = RejectedRetry;
            }
#pragma warning disable CA1031 // Une console injoignable ne doit jamais arrêter l'agent : nouvelle tentative avec attente croissante.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _failures++;
                LogExchangeFailed(logger, ex, server);
                await SetStateAsync(ManagementConnectionState.Unreachable, "Console injoignable : " + ex.Message, LogLevelKind.Warning, stoppingToken).ConfigureAwait(false);
                var heartbeat = TimeSpan.FromSeconds(ManagementProtocol.DefaultHeartbeatSeconds);
                var backoff = TimeSpan.FromSeconds(Math.Min(MaxBackoff.TotalSeconds, heartbeat.TotalSeconds * Math.Pow(2, Math.Min(_failures - 1, 6))));
                delay = backoff + TimeSpan.FromMilliseconds(Random.Shared.Next(0, 5000));
            }

            try
            {
                await _wake.WaitAsync(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>Un échange complet ; renvoie le délai avant le suivant.</summary>
    private async Task<TimeSpan> ExchangeAsync(Uri server, CancellationToken cancellationToken)
    {
        var credentials = store.Load();
        if (credentials is null || !string.Equals(credentials.ServerUrl, server.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            credentials = await EnrollAsync(server, credentials?.DeviceId, cancellationToken).ConfigureAwait(false);
        }

        state.Update(s => s with { DeviceId = credentials.DeviceId, ConsoleName = credentials.ConsoleName });

        var report = await reports.BuildAsync(_lastPolicy, cancellationToken).ConfigureAwait(false);
        var response = await transport.ReportAsync(server, credentials.DeviceId, credentials.DeviceSecret, report, cancellationToken).ConfigureAwait(false);
        if (response.Revoked)
        {
            throw new ManagementRejectedException("Ce poste a été retiré de la console.");
        }

        state.Update(s => s with { LastContactAt = clock.UtcNow });
        await SetStateAsync(ManagementConnectionState.Connected, null, LogLevelKind.Information, cancellationToken).ConfigureAwait(false);

        var followUp = false;
        if (response.Policy is { } policy)
        {
            _lastPolicy = await policies.ApplyAsync(policy, cancellationToken).ConfigureAwait(false);
            state.Update(s => s with { PolicyName = policy.Name, PolicyRevision = policy.Revision });
            var failed = _lastPolicy.Directives.Count(d => d.Outcome == PolicyDirectiveOutcome.Failed);
            await journal.WriteAsync(
                failed == 0 ? LogLevelKind.Information : LogLevelKind.Warning,
                LogCategory.Configuration,
                "ManagementPolicyApplied",
                $"Politique « {policy.Name} » (révision {policy.Revision}) reçue de la console : {_lastPolicy.Directives.Count(d => d.Outcome == PolicyDirectiveOutcome.Applied)} réglage(s) appliqué(s), {failed} en échec.",
                cancellationToken).ConfigureAwait(false);
            followUp = true;
        }

        foreach (var command in response.Commands.Take(20))
        {
            var result = await commands.ExecuteAsync(command, cancellationToken).ConfigureAwait(false);
            await transport.SendCommandResultAsync(server, credentials.DeviceId, credentials.DeviceSecret, command.CommandId, result, cancellationToken).ConfigureAwait(false);
            followUp = true;
        }

        var heartbeat = Math.Clamp(response.HeartbeatSeconds, ManagementProtocol.MinHeartbeatSeconds, ManagementProtocol.MaxHeartbeatSeconds);
        return followUp ? FollowUpDelay : TimeSpan.FromSeconds(heartbeat);
    }

    private async Task<ManagementCredentials> EnrollAsync(Uri server, Guid? previousDeviceId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(options.EnrollmentToken))
        {
            throw new ManagementRejectedException("Aucun jeton d'inscription configuré (Upline:Agent:Management:EnrollmentToken).");
        }

        state.Update(s => s with { State = ManagementConnectionState.Enrolling });
        var deviceId = previousDeviceId ?? Guid.NewGuid();
        var name = string.IsNullOrWhiteSpace(options.DeviceName) ? Environment.MachineName : options.DeviceName.Trim();
        var response = await transport.EnrollAsync(
            server,
            new EnrollRequest(ManagementProtocol.CurrentVersion, options.EnrollmentToken.Trim(), deviceId, name, ProductInfo.Version.ToString(3), System.Runtime.InteropServices.RuntimeInformation.OSDescription),
            cancellationToken).ConfigureAwait(false);

        var credentials = new ManagementCredentials(server.ToString(), response.DeviceId, response.DeviceSecret, response.ConsoleName, clock.UtcNow);
        store.Save(credentials);
        await journal.WriteAsync(LogLevelKind.Information, LogCategory.Configuration, "ManagementEnrolled",
            $"Poste inscrit auprès de la console « {response.ConsoleName} » ({server.Host}).", cancellationToken).ConfigureAwait(false);
        return credentials;
    }

    private async Task SetStateAsync(ManagementConnectionState newState, string? error, LogLevelKind level, CancellationToken cancellationToken)
    {
        var previous = state.Update(s => s with { State = newState, LastError = error });
        if (previous.State == newState)
        {
            return;
        }

        var message = newState switch
        {
            ManagementConnectionState.Connected => "Connexion à la console d'administration établie.",
            ManagementConnectionState.Unreachable => "Console d'administration injoignable ; nouvelle tentative automatique.",
            ManagementConnectionState.Rejected => "La console d'administration a refusé ce poste : " + error,
            _ => null,
        };

        if (message is not null)
        {
            try
            {
                await journal.WriteAsync(level, LogCategory.Communication, "ManagementConnection", message, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Échange avec la console {Server} en échec")]
    private static partial void LogExchangeFailed(ILogger logger, Exception exception, Uri server);
}
