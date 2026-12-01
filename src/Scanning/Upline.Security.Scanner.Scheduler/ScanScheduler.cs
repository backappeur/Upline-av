using System.Globalization;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Scanning;

namespace Upline.Security.Scanner.Scheduler;

/// <summary>
/// Récurrence d'une analyse planifiée, stockée sous forme texte :
/// « daily@HH:mm » ou « weekly:Mon@HH:mm » (heure locale du poste).
/// </summary>
public sealed record ScanRecurrence(ScheduleFrequency Frequency, DayOfWeek? Day, TimeOnly Time)
{
    public static ScanRecurrence Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        var at = value.IndexOf('@', StringComparison.Ordinal);
        if (at < 0 || !TimeOnly.TryParseExact(value[(at + 1)..], "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
        {
            throw new FormatException($"Récurrence invalide : {value}");
        }

        var kind = value[..at];
        if (kind == "daily")
        {
            return new ScanRecurrence(ScheduleFrequency.Daily, null, time);
        }

        if (kind.StartsWith("weekly:", StringComparison.Ordinal) && Enum.TryParse<DayOfWeek>(Expand(kind[7..]), true, out var day))
        {
            return new ScanRecurrence(ScheduleFrequency.Weekly, day, time);
        }

        throw new FormatException($"Récurrence invalide : {value}");
    }

    public override string ToString() => Frequency == ScheduleFrequency.Daily
        ? $"daily@{Time.ToString("HH:mm", CultureInfo.InvariantCulture)}"
        : $"weekly:{Day!.Value.ToString()[..3]}@{Time.ToString("HH:mm", CultureInfo.InvariantCulture)}";

    /// <summary>Prochaine échéance strictement postérieure à <paramref name="afterUtc"/>, en UTC.</summary>
    public DateTime NextOccurrenceUtc(DateTime afterUtc, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var local = TimeZoneInfo.ConvertTimeFromUtc(Guard.Utc(afterUtc), zone);
        for (var offset = 0; offset <= 8; offset++)
        {
            var date = DateOnly.FromDateTime(local).AddDays(offset);
            if (Frequency == ScheduleFrequency.Weekly && date.DayOfWeek != Day)
            {
                continue;
            }

            var candidate = date.ToDateTime(Time, DateTimeKind.Unspecified);
            if (zone.IsInvalidTime(candidate))
            {
                candidate = candidate.AddHours(1);
            }

            var utc = TimeZoneInfo.ConvertTimeToUtc(candidate, zone);
            if (utc > afterUtc)
            {
                return utc;
            }
        }

        throw new InvalidOperationException("Aucune échéance calculable.");
    }

    private static string Expand(string day) => day.Length == 3
        ? Enum.GetNames<DayOfWeek>().FirstOrDefault(n => n.StartsWith(day, StringComparison.OrdinalIgnoreCase)) ?? day
        : day;
}

/// <summary>Planification telle que persistée par l'agent.</summary>
public sealed record ScheduleEntry(Guid Id, string Name, ScanType ScanType, string Recurrence, bool IsEnabled, DateTime? NextRunAt, DateTime? LastRunAt);

public interface IScheduleStore
{
    Task<IReadOnlyList<ScheduleEntry>> ListAsync(CancellationToken cancellationToken);

    Task SaveAsync(ScheduleEntry entry, CancellationToken cancellationToken);
}

/// <summary>
/// Planificateur des analyses. Il démarre l'analyse prévue via le service d'analyse ; si une
/// analyse est déjà en cours, l'échéance est reportée à la suivante et l'événement journalisé.
/// </summary>
public sealed partial class ScanScheduler(
    IScheduleStore store,
    IScanService scanner,
    IClock clock,
    ILogger<ScanScheduler> logger) : ISecurityModule, IDisposable
{
    public const string Id = "scanner.scheduler";
    public const string Actor = "Planificateur";
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(30);

    // Recréé à chaque démarrage : le module peut être arrêté puis redémarré (changement de licence).
    private CancellationTokenSource _stop = new();
    private Task? _loop;
    private string _lastMessage = "Démarrage.";

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Scanning;

    public TimeZoneInfo Zone { get; init; } = TimeZoneInfo.Local;

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await EnsureDefaultsAsync(cancellationToken).ConfigureAwait(false);
        if (_stop.IsCancellationRequested)
        {
            _stop.Dispose();
            _stop = new CancellationTokenSource();
        }

        var token = _stop.Token;
        _loop = Task.Run(() => LoopAsync(token), CancellationToken.None);
    }

    public async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null)
        {
            try
            {
                await _loop.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }
    }

    public async Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var entries = await store.ListAsync(cancellationToken).ConfigureAwait(false);
        var next = entries.Where(e => e.IsEnabled && e.NextRunAt is not null).OrderBy(e => e.NextRunAt).FirstOrDefault();
        var status = _loop is { IsFaulted: true } ? ModuleStatus.Faulted : ModuleStatus.Healthy;
        var message = next is null
            ? "Aucune analyse planifiée active."
            : $"Prochaine analyse : {next.Name}, {TimeZoneInfo.ConvertTimeFromUtc(next.NextRunAt!.Value, Zone).ToString("g", CultureInfo.GetCultureInfo("fr-FR"))}.";
        return new ModuleHealth(Id, Version, status, clock.UtcNow, status == ModuleStatus.Healthy ? message : _lastMessage);
    }

    public async Task<IReadOnlyList<ScheduledScanDto>> ListAsync(CancellationToken cancellationToken) =>
        (await store.ListAsync(cancellationToken).ConfigureAwait(false)).Select(ToDto).ToList();

    public async Task<ScheduledScanDto> UpdateAsync(ScheduledScanUpdateRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        var entries = await store.ListAsync(cancellationToken).ConfigureAwait(false);
        var entry = entries.FirstOrDefault(e => e.Id == request.Id) ?? throw new UplineValidationException("Planification introuvable.");
        var recurrence = new ScanRecurrence(request.Frequency, request.Frequency == ScheduleFrequency.Weekly ? request.Day : null, TimeOnly.ParseExact(request.Time, "HH:mm", CultureInfo.InvariantCulture));
        var updated = entry with
        {
            ScanType = request.ScanType,
            Recurrence = recurrence.ToString(),
            IsEnabled = request.IsEnabled,
            NextRunAt = request.IsEnabled ? recurrence.NextOccurrenceUtc(clock.UtcNow, Zone) : null,
            Name = request.ScanType == ScanType.Full ? "Analyse complète planifiée" : "Analyse rapide planifiée",
        };
        await store.SaveAsync(updated, cancellationToken).ConfigureAwait(false);
        return ToDto(updated);
    }

    /// <summary>Exécute une passe du planificateur (appelée périodiquement ; exposée pour les tests).</summary>
    public async Task RunDueAsync(CancellationToken cancellationToken)
    {
        var now = clock.UtcNow;
        foreach (var entry in await store.ListAsync(cancellationToken).ConfigureAwait(false))
        {
            if (!entry.IsEnabled || entry.NextRunAt is null || entry.NextRunAt > now)
            {
                continue;
            }

            var recurrence = ScanRecurrence.Parse(entry.Recurrence);
            var next = recurrence.NextOccurrenceUtc(now, Zone);
            try
            {
                await scanner.StartAsync(new ScanRequest(entry.ScanType), Actor, ScanOrigin.Scheduled, cancellationToken).ConfigureAwait(false);
                await store.SaveAsync(entry with { LastRunAt = now, NextRunAt = next }, cancellationToken).ConfigureAwait(false);
                _lastMessage = $"{entry.Name} lancée.";
                LogStarted(logger, entry.Name);
            }
            catch (UplineValidationException ex)
            {
                // Une analyse est déjà en cours : on passe à l'échéance suivante.
                await store.SaveAsync(entry with { NextRunAt = next }, cancellationToken).ConfigureAwait(false);
                _lastMessage = $"{entry.Name} reportée : {ex.Message}";
                LogPostponed(logger, entry.Name, ex.Message);
            }
        }
    }

    public void Dispose() => _stop.Dispose();

    private async Task LoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(Tick);
        do
        {
            try
            {
                await RunDueAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _lastMessage = ex.Message;
                LogTickFailed(logger, ex);
            }
        }
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false));
    }

    private async Task EnsureDefaultsAsync(CancellationToken cancellationToken)
    {
        var entries = await store.ListAsync(cancellationToken).ConfigureAwait(false);
        if (entries.Count > 0)
        {
            // Recalcule une échéance manquante (ex. après un arrêt prolongé du poste).
            foreach (var entry in entries.Where(e => e.IsEnabled && (e.NextRunAt is null || e.NextRunAt < clock.UtcNow.AddDays(-7))))
            {
                await store.SaveAsync(entry with { NextRunAt = ScanRecurrence.Parse(entry.Recurrence).NextOccurrenceUtc(clock.UtcNow, Zone) }, cancellationToken).ConfigureAwait(false);
            }

            return;
        }

        // Par défaut : une analyse rapide hebdomadaire, le dimanche à 12:30 (modifiable).
        var recurrence = new ScanRecurrence(ScheduleFrequency.Weekly, DayOfWeek.Sunday, new TimeOnly(12, 30));
        await store.SaveAsync(new ScheduleEntry(Guid.CreateVersion7(), "Analyse rapide planifiée", ScanType.Quick, recurrence.ToString(), true, recurrence.NextOccurrenceUtc(clock.UtcNow, Zone), null), cancellationToken).ConfigureAwait(false);
    }

    private static ScheduledScanDto ToDto(ScheduleEntry entry)
    {
        var recurrence = ScanRecurrence.Parse(entry.Recurrence);
        return new ScheduledScanDto(entry.Id, entry.Name, entry.ScanType, recurrence.Frequency, recurrence.Day, recurrence.Time.ToString("HH:mm", CultureInfo.InvariantCulture), entry.IsEnabled, entry.NextRunAt, entry.LastRunAt);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Analyse planifiée lancée : {Name}")]
    private static partial void LogStarted(ILogger logger, string name);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Analyse planifiée {Name} reportée : {Reason}")]
    private static partial void LogPostponed(ILogger logger, string name, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "Erreur du planificateur")]
    private static partial void LogTickFailed(ILogger logger, Exception exception);
}
