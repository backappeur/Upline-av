using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Protection;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;
using Upline.Security.Protection.Ransomware;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Paramètres anti-ransomware stockés dans AppSettings (chaque modification est auditée).</summary>
public sealed class RansomwareSettingsStore(ConfigurationService configuration) : IRansomwareSettingsStore
{
    public async Task<RansomwareSettingsDto?> GetAsync(CancellationToken cancellationToken)
    {
        if (!await configuration.GetBoolAsync(SettingKeys.RansomwareConfigured, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new RansomwareSettingsDto(
            await configuration.GetBoolAsync(SettingKeys.RansomwareEnabled, cancellationToken).ConfigureAwait(false),
            Enum.Parse<RansomwareAction>(await configuration.GetAsync(SettingKeys.RansomwareAction, cancellationToken).ConfigureAwait(false)),
            Enum.Parse<RansomwareSensitivity>(await configuration.GetAsync(SettingKeys.RansomwareSensitivity, cancellationToken).ConfigureAwait(false)),
            JsonSerializer.Deserialize<string[]>(await configuration.GetAsync(SettingKeys.RansomwareFolders, cancellationToken).ConfigureAwait(false)) ?? [],
            JsonSerializer.Deserialize<string[]>(await configuration.GetAsync(SettingKeys.RansomwareTrustedApps, cancellationToken).ConfigureAwait(false)) ?? [],
            await configuration.GetBoolAsync(SettingKeys.RansomwareDecoys, cancellationToken).ConfigureAwait(false));
    }

    public async Task SaveAsync(RansomwareSettingsDto settings, string changedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        await configuration.SetAsync(SettingKeys.RansomwareFolders, JsonSerializer.Serialize(settings.ProtectedFolders), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareTrustedApps, JsonSerializer.Serialize(settings.TrustedApplications), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareAction, settings.Action.ToString(), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareSensitivity, settings.Sensitivity.ToString(), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareDecoys, settings.DecoyFiles ? "true" : "false", changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareEnabled, settings.Enabled ? "true" : "false", changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RansomwareConfigured, "true", changedBy, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// Incident anti-ransomware : une menace (ThreatEvents, source Ransomware) visible dans le centre des menaces,
/// un événement de sécurité détaillé (SecurityEvents), une entrée du journal d'activité et des notifications.
/// </summary>
public sealed partial class RansomwareIncidentSink(
    IDbContextFactory<UplineDbContext> factory,
    INotificationPublisher publisher,
    IActivityJournal journal,
    ILogger<RansomwareIncidentSink> logger) : IRansomwareIncidentSink
{
    public const string EventSource = RansomwareShieldService.Id;
    private const int MaxDescription = 4000;

    public async Task RecordAsync(RansomwareIncidentDto incident, string? executableSha256, Guid? quarantineItemId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var threatName = incident.Indicators.Contains(RansomwareIndicator.DecoyTouched) ? RansomwareShieldService.ThreatNameDecoy : RansomwareShieldService.ThreatNameBehavior;
        var path = incident.ProcessPath ?? incident.ProcessName;
        await using (var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false))
        {
            var threat = new ThreatEvent
            {
                ThreatName = threatName,
                Category = ThreatCategory.Ransomware,
                Severity = ThreatSeverity.Critical,
                Status = DetectionStatus.Detected,
                ConfidenceScore = Math.Clamp(incident.Score / 100.0, 0.5, 1.0),
                FilePath = path.Length > 2048 ? path[..2048] : path,
                Sha256 = executableSha256,
                Source = ThreatSource.Ransomware,
                ActionTaken = incident.ExecutableQuarantined ? ThreatAction.Quarantined : ThreatAction.None,
                DetectedAt = incident.DetectedAt,
            };
            db.ThreatEvents.Add(threat);
            db.SecurityEvents.Add(new SecurityEvent
            {
                Id = incident.Id,
                Timestamp = incident.DetectedAt,
                EventType = incident.ProcessStopped ? "RansomwareBlocked" : "RansomwareAlert",
                Severity = ThreatSeverity.Critical,
                Description = Serialize(incident),
                RelatedEntityId = threat.Id,
                Source = EventSource,
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            if (quarantineItemId is { } itemId)
            {
                await db.QuarantineItems.Where(q => q.Id == itemId)
                    .ExecuteUpdateAsync(s => s.SetProperty(q => q.ThreatEventId, threat.Id), cancellationToken).ConfigureAwait(false);
            }

            await SafePublishAsync(NotificationTypes.ThreatDetected, new ThreatEventNotification(
                Guid.Empty, threat.Id, path, threatName, DetectionStatus.Detected, ThreatSeverity.Critical, threat.ConfidenceScore, incident.ExecutableQuarantined, quarantineItemId), cancellationToken).ConfigureAwait(false);
        }

        await SafePublishAsync(NotificationTypes.RansomwareBlocked, incident, cancellationToken).ConfigureAwait(false);
        var outcome = incident.ProcessStopped ? "processus arrêté" : "alerte, processus non arrêté";
        await journal.WriteAsync(
            incident.ProcessStopped ? LogLevelKind.Warning : LogLevelKind.Error,
            LogCategory.Detection,
            incident.ProcessStopped ? "RansomwareBlocked" : "RansomwareAlert",
            $"Comportement de rançongiciel : {incident.ProcessName} (PID {incident.ProcessId}) a altéré {incident.FilesAffected} fichier(s) protégé(s) ; {outcome}. {incident.Message}",
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<RansomwareIncidentDto>> ListAsync(int max, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.SecurityEvents.AsNoTracking()
            .Where(e => e.Source == EventSource)
            .OrderByDescending(e => e.Timestamp)
            .Take(Math.Clamp(max, 1, 200))
            .Select(e => e.Description)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var result = new List<RansomwareIncidentDto>(rows.Count);
        foreach (var row in rows)
        {
            try
            {
                if (PipeProtocol.Deserialize<RansomwareIncidentDto>(row) is { } incident)
                {
                    result.Add(incident);
                }
            }
            catch (JsonException)
            {
                // Entrée illisible : ignorée.
            }
        }

        return result;
    }

    /// <summary>Description JSON bornée : les exemples de fichiers sont réduits si nécessaire.</summary>
    private static string Serialize(RansomwareIncidentDto incident)
    {
        var current = incident;
        var json = PipeProtocol.Serialize(current);
        while (json.Length > MaxDescription && current.SampleFiles.Count > 0)
        {
            current = current with { SampleFiles = current.SampleFiles.Take(current.SampleFiles.Count - 1).ToList() };
            json = PipeProtocol.Serialize(current);
        }

        if (json.Length > MaxDescription)
        {
            current = current with { Message = current.Message[..Math.Min(current.Message.Length, 500)], ProcessPath = null };
            json = PipeProtocol.Serialize(current);
        }

        return json;
    }

    private async Task SafePublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken)
    {
        try
        {
            await publisher.PublishAsync(eventType, payload, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Une interface déconnectée ne doit jamais interrompre la réponse à un incident.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogPublishFailed(logger, ex, eventType);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Diffusion de la notification {EventType} impossible")]
    private static partial void LogPublishFailed(ILogger logger, Exception exception, string eventType);
}
