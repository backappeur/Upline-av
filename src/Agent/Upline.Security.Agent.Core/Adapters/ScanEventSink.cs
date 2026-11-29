using System.Globalization;
using Microsoft.Extensions.Logging;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;
using Upline.Security.Scanner.Core;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>
/// Relaie les événements d'analyse vers les interfaces connectées (notifications Named Pipe)
/// et vers le journal d'activité. Une erreur de diffusion n'interrompt jamais l'analyse.
/// </summary>
public sealed partial class ScanEventSink(INotificationPublisher publisher, IActivityJournal journal, ILogger<ScanEventSink> logger) : IScanEventSink
{
    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    public async Task OnStartedAsync(ScanProgress progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(progress);
        await SafePublishAsync(NotificationTypes.ScanStarted, progress, cancellationToken).ConfigureAwait(false);
        await journal.WriteAsync(LogLevelKind.Information, LogCategory.Scan, "ScanStarted", $"Analyse {Describe(progress.ScanType)} démarrée.", cancellationToken).ConfigureAwait(false);
    }

    public Task OnProgressAsync(ScanProgress progress, CancellationToken cancellationToken) =>
        SafePublishAsync(NotificationTypes.ScanProgressChanged, progress, cancellationToken);

    public async Task OnThreatAsync(ThreatFound threat, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(threat);
        var verdict = threat.Verdict;
        var quarantined = threat.Response == ThreatResponse.Quarantined;
        var notification = new ThreatEventNotification(
            threat.ScanId,
            threat.ThreatId,
            verdict.FilePath,
            verdict.ThreatName ?? "Inconnu",
            verdict.Status,
            verdict.Severity,
            verdict.ConfidenceScore,
            quarantined,
            threat.QuarantineItemId);

        await SafePublishAsync(NotificationTypes.ThreatDetected, notification, cancellationToken).ConfigureAwait(false);
        if (quarantined)
        {
            await SafePublishAsync(NotificationTypes.ThreatQuarantined, notification, cancellationToken).ConfigureAwait(false);
        }

        var kind = verdict.Status == DetectionStatus.Detected ? "Menace détectée" : "Fichier suspect";
        var action = threat.Response switch
        {
            ThreatResponse.Quarantined => "mis en quarantaine",
            ThreatResponse.QuarantineFailed => "mise en quarantaine impossible",
            _ => verdict.Status == DetectionStatus.Detected ? "aucune action automatique" : "signalé, aucune action (indice, pas une preuve)",
        };
        var level = verdict.Status == DetectionStatus.Detected ? LogLevelKind.Warning : LogLevelKind.Information;
        await journal.WriteAsync(level, LogCategory.Detection, verdict.Status == DetectionStatus.Detected ? "ThreatDetected" : "SuspiciousFile",
            $"{kind} : {verdict.ThreatName ?? "inconnu"} dans {verdict.FilePath} ({action}).", cancellationToken).ConfigureAwait(false);
    }

    public async Task OnCompletedAsync(ScanProgress progress, ScanCompletion completion, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(progress);
        ArgumentNullException.ThrowIfNull(completion);
        await SafePublishAsync(NotificationTypes.ScanCompleted, new ScanCompletedNotification(progress, completion.Verdict, completion.DurationMs, completion.Notes), cancellationToken).ConfigureAwait(false);

        var level = completion.Status switch
        {
            ScanStatus.Failed => LogLevelKind.Error,
            ScanStatus.CompletedWithWarnings => LogLevelKind.Warning,
            _ when completion.ThreatsFound > 0 => LogLevelKind.Warning,
            _ => LogLevelKind.Information,
        };
        var outcome = completion.Status switch
        {
            ScanStatus.Cancelled => "annulée",
            ScanStatus.Failed => "en échec",
            ScanStatus.CompletedWithWarnings => "terminée avec avertissements",
            _ => "terminée",
        };
        var message = string.Format(
            Fr,
            "Analyse {0} {1} : {2:N0} fichiers, {3} menace(s), {4} suspect(s), {5} non analysé(s), {6:N1} s.",
            Describe(progress.ScanType),
            outcome,
            completion.FilesScanned,
            completion.ThreatsFound,
            completion.SuspiciousFound,
            completion.ErrorsCount,
            completion.DurationMs / 1000.0);
        await journal.WriteAsync(level, LogCategory.Scan, "ScanCompleted", message, cancellationToken).ConfigureAwait(false);
    }

    private static string Describe(ScanType type) => type switch
    {
        ScanType.Quick => "rapide",
        ScanType.Full => "complète",
        ScanType.Custom => "personnalisée",
        ScanType.SingleFile => "de fichier",
        ScanType.RemovableDrive => "de lecteur amovible",
        _ => type.ToString(),
    };

    private async Task SafePublishAsync<T>(string eventType, T payload, CancellationToken cancellationToken)
    {
        try
        {
            await publisher.PublishAsync(eventType, payload, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Une interface déconnectée ne doit jamais interrompre l'analyse.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogPublishFailed(logger, ex, eventType);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Diffusion de la notification {EventType} impossible")]
    private static partial void LogPublishFailed(ILogger logger, Exception exception, string eventType);
}
