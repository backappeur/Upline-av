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
using Upline.Security.Protection.Realtime;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>Réglages de la protection en temps réel : AppSettings (options) et Exclusions (portée All ou Realtime).</summary>
public sealed class RealtimeSettingsStore(IDbContextFactory<UplineDbContext> factory, ConfigurationService configuration) : IRealtimeSettingsStore
{
    public async Task<RealtimeSettingsSnapshot> GetAsync(CancellationToken cancellationToken)
    {
        var extra = await configuration.GetAsync(SettingKeys.RealtimeExtraPaths, cancellationToken).ConfigureAwait(false);
        var settings = new RealtimeSettingsDto(
            await configuration.GetBoolAsync(SettingKeys.RealtimeEnabled, cancellationToken).ConfigureAwait(false),
            await configuration.GetBoolAsync(SettingKeys.RealtimeAutoQuarantine, cancellationToken).ConfigureAwait(false),
            await configuration.GetBoolAsync(SettingKeys.RealtimeTerminateProcesses, cancellationToken).ConfigureAwait(false),
            await configuration.GetBoolAsync(SettingKeys.RealtimeScanAllFiles, cancellationToken).ConfigureAwait(false),
            extra.Length == 0 ? [] : extra.Split('|', StringSplitOptions.RemoveEmptyEntries));

        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var exclusions = await db.Exclusions.AsNoTracking()
            .Where(e => e.IsEnabled && (e.Scope == ExclusionScope.All || e.Scope == ExclusionScope.Realtime))
            .ToListAsync(cancellationToken).ConfigureAwait(false);

        return new RealtimeSettingsSnapshot(
            settings,
            exclusions.Where(e => e.Kind == ExclusionKind.Path).Select(e => e.Value).ToList(),
            exclusions.Where(e => e.Kind == ExclusionKind.Extension).Select(e => e.Value).ToList(),
            exclusions.Where(e => e.Kind == ExclusionKind.Sha256).Select(e => e.Value.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal),
            RealtimeSettingsSnapshot.DefaultMaxFileSizeBytes);
    }

    public async Task SaveAsync(RealtimeSettingsDto settings, string changedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        await configuration.SetAsync(SettingKeys.RealtimeEnabled, Bool(settings.Enabled), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RealtimeAutoQuarantine, Bool(settings.AutoQuarantine), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RealtimeTerminateProcesses, Bool(settings.TerminateProcesses), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RealtimeScanAllFiles, Bool(settings.ScanAllFiles), changedBy, cancellationToken).ConfigureAwait(false);
        await configuration.SetAsync(SettingKeys.RealtimeExtraPaths, string.Join('|', settings.ExtraPaths ?? []), changedBy, cancellationToken).ConfigureAwait(false);
    }

    private static string Bool(bool value) => value ? "true" : "false";
}

/// <summary>Détections en temps réel : table ThreatEvents, source « Realtime » (sans analyse associée).</summary>
public sealed class RealtimeStore(IDbContextFactory<UplineDbContext> factory) : IRealtimeStore
{
    public async Task<Guid> RecordThreatAsync(FileVerdict verdict, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(verdict);
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var threat = new ThreatEvent
        {
            ThreatName = verdict.ThreatName ?? "Inconnu",
            Category = verdict.Category,
            Severity = verdict.Severity,
            Status = verdict.Status,
            ConfidenceScore = verdict.ConfidenceScore,
            FilePath = verdict.FilePath,
            Sha256 = verdict.Sha256,
            Source = ThreatSource.Realtime,
            ActionTaken = ThreatAction.None,
            DetectedAt = verdict.AnalyzedAt,
        };
        db.ThreatEvents.Add(threat);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return threat.Id;
    }

    public async Task SetResponseAsync(Guid threatId, RealtimeResponse response, CancellationToken cancellationToken)
    {
        var action = response == RealtimeResponse.Quarantined ? ThreatAction.Quarantined : ThreatAction.None;
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.ThreatEvents.Where(t => t.Id == threatId)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ActionTaken, action), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<RealtimeDetectionRecord>> GetRecentAsync(int count, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var items = await db.ThreatEvents.AsNoTracking()
            .Where(t => t.Source == ThreatSource.Realtime)
            .OrderByDescending(t => t.DetectedAt)
            .Take(count)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return items.Select(t => new RealtimeDetectionRecord(t.Id, t.DetectedAt, t.FilePath, t.ThreatName, t.Status, t.Severity, t.ActionTaken.ToString())).ToList();
    }

    public async Task<int> CountDetectedAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.ThreatEvents.CountAsync(t => t.Source == ThreatSource.Realtime && t.Status == DetectionStatus.Detected, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// Relaie les détections en temps réel vers les interfaces connectées (ThreatDetected,
/// ThreatQuarantined, ProtectionStateChanged) et vers le journal d'activité.
/// </summary>
public sealed partial class RealtimeEventSink(INotificationPublisher publisher, IActivityJournal journal, ILogger<RealtimeEventSink> logger) : IRealtimeEventSink
{
    public async Task OnThreatAsync(RealtimeThreatEvent threat, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(threat);
        var verdict = threat.Verdict;
        var quarantined = threat.Response == RealtimeResponse.Quarantined;
        var notification = new ThreatEventNotification(
            Guid.Empty,
            threat.ThreatId,
            verdict.FilePath,
            verdict.ThreatName ?? "Inconnu",
            verdict.Status,
            verdict.Severity,
            verdict.ConfidenceScore,
            quarantined,
            threat.QuarantineItemId,
            ThreatSource.Realtime.ToString(),
            threat.Trigger);

        await SafePublishAsync(NotificationTypes.ThreatDetected, notification, cancellationToken).ConfigureAwait(false);
        if (quarantined)
        {
            await SafePublishAsync(NotificationTypes.ThreatQuarantined, notification, cancellationToken).ConfigureAwait(false);
        }

        var origin = threat.Trigger switch
        {
            RealtimeTrigger.Created => "à sa création",
            RealtimeTrigger.Modified => "à sa modification",
            RealtimeTrigger.Renamed => "à son renommage",
            _ => threat.ProcessName is null ? "à son exécution" : $"à son exécution ({threat.ProcessName})",
        };
        var action = threat.Response switch
        {
            RealtimeResponse.Quarantined => threat.ProcessTerminated ? "processus arrêté, fichier mis en quarantaine" : "mis en quarantaine immédiatement",
            RealtimeResponse.QuarantineFailed => threat.ProcessTerminated ? "processus arrêté, mise en quarantaine impossible" : "mise en quarantaine impossible",
            _ when verdict.Status == DetectionStatus.Detected => threat.ProcessTerminated ? "processus arrêté, quarantaine automatique désactivée" : "quarantaine automatique désactivée",
            _ => "signalé, aucune action (indice, pas une preuve)",
        };
        var detected = verdict.Status == DetectionStatus.Detected;
        await journal.WriteAsync(
            detected ? LogLevelKind.Warning : LogLevelKind.Information,
            LogCategory.Detection,
            detected ? "RealtimeThreatBlocked" : "RealtimeSuspiciousFile",
            $"Protection en temps réel : {(detected ? "menace" : "fichier suspect")} {verdict.ThreatName ?? "inconnu"} dans {verdict.FilePath}, {origin} ({action}).",
            cancellationToken).ConfigureAwait(false);
    }

    public async Task OnStateChangedAsync(RealtimeState previous, RealtimeState current, string message, CancellationToken cancellationToken)
    {
        await SafePublishAsync(NotificationTypes.ProtectionStateChanged, new RealtimeStateChangedEvent(previous, current, message), cancellationToken).ConfigureAwait(false);
        if (previous == current)
        {
            return;
        }

        var level = current switch
        {
            RealtimeState.Active => LogLevelKind.Information,
            RealtimeState.Disabled or RealtimeState.Degraded => LogLevelKind.Warning,
            _ => LogLevelKind.Error,
        };
        var text = current switch
        {
            RealtimeState.Active => "Protection en temps réel activée.",
            RealtimeState.Disabled => "Protection en temps réel désactivée par un administrateur.",
            _ => $"Protection en temps réel : {message}",
        };
        await journal.WriteAsync(level, LogCategory.Security, "RealtimeStateChanged", text, cancellationToken).ConfigureAwait(false);
    }

    public Task OnWarningAsync(string eventType, string message, CancellationToken cancellationToken) =>
        journal.WriteAsync(LogLevelKind.Warning, LogCategory.Security, eventType, message, cancellationToken);

    private async Task SafePublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken)
    {
        try
        {
            await publisher.PublishAsync(eventType, payload, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Une interface déconnectée ne doit jamais interrompre la protection.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogPublishFailed(logger, ex, eventType);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Diffusion de la notification {EventType} impossible")]
    private static partial void LogPublishFailed(ILogger logger, Exception exception, string eventType);
}
