using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Detection.Contracts;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

/// <summary>Libellés et teintes partagés par les pages du moteur antivirus.</summary>
internal static class Verdicts
{
    private static LocalizationManager L => LocalizationManager.Instance;

    public static string Text(DetectionStatus? status) => status is null ? "—" : L["Verdict_" + status];

    public static Tone ToneOf(DetectionStatus? status) => status switch
    {
        DetectionStatus.Clean => Tone.Success,
        DetectionStatus.Detected => Tone.Danger,
        DetectionStatus.Suspicious => Tone.Warning,
        DetectionStatus.Inconclusive or DetectionStatus.Error => Tone.Warning,
        _ => Tone.Neutral,
    };

    public static string Action(string? action) => string.IsNullOrEmpty(action) ? "—" : L["ThreatAction_" + action];

    public static string Severity(ThreatSeverity severity) => L["Severity_" + severity];

    public static string ScanStatusText(ScanStatus status) => L["ScanStatus_" + status];

    public static Tone ScanTone(ScanStatus status, int threats) => status switch
    {
        ScanStatus.Failed => Tone.Danger,
        ScanStatus.Cancelled => Tone.Neutral,
        ScanStatus.CompletedWithWarnings => Tone.Warning,
        ScanStatus.Completed when threats > 0 => Tone.Danger,
        ScanStatus.Completed => Tone.Success,
        _ => Tone.Info,
    };

    public static string Size(long bytes)
    {
        string[] units = ["o", "Ko", "Mo", "Go", "To"];
        double value = bytes;
        var unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit == 0 ? $"{bytes} {units[0]}" : value.ToString("0.#", L.Culture) + " " + units[unit];
    }

    public static string Duration(TimeSpan span) => span.TotalHours >= 1
        ? span.ToString(@"h\:mm\:ss", CultureInfo.InvariantCulture)
        : span.ToString(@"mm\:ss", CultureInfo.InvariantCulture);
}

public sealed record ScanOption(ScanType Type, string Glyph, string Title, string Description, IRelayCommand Command, bool IsAvailable, string? UnavailableReason);

/// <summary>
/// Analyse à la demande : démarre une analyse réelle dans le service, suit sa progression
/// par notifications et propose l'annulation. Aucune valeur n'est simulée côté interface.
/// </summary>
public sealed partial class ScanViewModel : PageViewModel
{
    private readonly Action<string> _navigate;
    private readonly IFileDialogs _dialogs;
    private DateTime? _startedAt;

    public ScanViewModel(AgentConnection connection, Action<string> navigate, IFileDialogs dialogs)
        : base(connection)
    {
        _navigate = navigate;
        _dialogs = dialogs;
        BuildOptions();
    }

    public ObservableCollection<ScanOption> Options { get; } = [];

    [ObservableProperty]
    public partial ScanProgress? Progress { get; set; }

    [ObservableProperty]
    public partial bool IsRunning { get; set; }

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    [ObservableProperty]
    public partial string StatusTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StatusDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone StatusTone { get; set; } = Tone.Info;

    [ObservableProperty]
    public partial string FilesText { get; set; } = "0";

    [ObservableProperty]
    public partial string ThreatsText { get; set; } = "0";

    [ObservableProperty]
    public partial string SuspiciousText { get; set; } = "0";

    [ObservableProperty]
    public partial string ErrorsText { get; set; } = "0";

    [ObservableProperty]
    public partial string ElapsedText { get; set; } = "00:00";

    [ObservableProperty]
    public partial string VolumeText { get; set; } = "0 o";

    [ObservableProperty]
    public partial string? CurrentTarget { get; set; }

    [ObservableProperty]
    public partial string EnginesInfo { get; set; } = string.Empty;

    public Guid? LastScanId => Progress?.ScanId;

    [RelayCommand]
    private Task CancelAsync() => Progress is { } p
        ? Connection.SendAsync<ScanIdRequest>(Operations.ScanCancel, new ScanIdRequest(p.ScanId))
        : Task.CompletedTask;

    [RelayCommand]
    private void OpenReport() => _navigate("reports");

    [RelayCommand]
    private void OpenThreats() => _navigate("threats");

    /// <summary>Démarre une analyse (aussi utilisé par le tableau de bord et l'outil de capture).</summary>
    public async Task StartAsync(ScanType type, IReadOnlyList<string>? targets = null)
    {
        ErrorMessage = null;
        try
        {
            var progress = await Connection.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(type, targets));
            Apply(progress);
        }
        catch (AgentRequestException ex)
        {
            ErrorMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Error_AccessDenied"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            ErrorMessage = L["Error_NotConnected"];
        }
    }

    public override void OnNotification(LocalNotification notification)
    {
        ArgumentNullException.ThrowIfNull(notification);
        if (notification.PayloadJson is null)
        {
            return;
        }

        switch (notification.EventType)
        {
            case NotificationTypes.ScanStarted or NotificationTypes.ScanProgressChanged:
                if (PipeProtocol.Deserialize<ScanProgress>(notification.PayloadJson) is { } p)
                {
                    Apply(p);
                }

                break;
            case NotificationTypes.ScanCompleted:
                if (PipeProtocol.Deserialize<ScanCompletedNotification>(notification.PayloadJson) is { } done)
                {
                    Apply(done.Progress);
                }

                break;
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var report = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        var detection = report.Modules.Where(m => m.Category == Contracts.Modules.ModuleCategory.Detection).ToList();
        var healthy = detection.Count(m => m.Status == Contracts.Modules.ModuleStatus.Healthy);
        EnginesInfo = report.DetectionContent is { } c
            ? L.Format("Scan_EnginesInfo", healthy, detection.Count, c.SignaturesVersion ?? "—", c.YaraRulesVersion ?? L["Common_None"])
            : L.Format("Scan_EnginesInfoShort", healthy, detection.Count);
        if (report.ActiveScan is { } active)
        {
            Apply(active);
        }
        else if (Progress is { IsFinished: false } stale)
        {
            // L'analyse suivie s'est terminée hors de cette page : relire son état final.
            Apply(await Connection.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(stale.ScanId), cancellationToken));
        }
    }

    private void BuildOptions()
    {
        Options.Clear();
        Options.Add(new(ScanType.Quick, "", L["Scan_Quick"], L["Scan_Quick_Desc"], new AsyncRelayCommand(() => StartAsync(ScanType.Quick)), true, null));
        Options.Add(new(ScanType.Full, "", L["Scan_Full"], L["Scan_Full_Desc"], new AsyncRelayCommand(() => StartAsync(ScanType.Full)), true, null));
        Options.Add(new(ScanType.Custom, "", L["Scan_Custom"], L["Scan_Custom_Desc"], new AsyncRelayCommand(PickFolderAsync), true, null));
        Options.Add(new(ScanType.SingleFile, "", L["Scan_SingleFile"], L["Scan_SingleFile_Desc"], new AsyncRelayCommand(PickFileAsync), true, null));

        var removable = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.RootDirectory.FullName).ToList();
        Options.Add(new(
            ScanType.RemovableDrive,
            "",
            L["Scan_Removable"],
            removable.Count > 0 ? L.Format("Scan_RemovableFound", string.Join(", ", removable)) : L["Scan_Removable_Desc"],
            new AsyncRelayCommand(() => StartAsync(ScanType.RemovableDrive, removable), () => removable.Count > 0),
            removable.Count > 0,
            removable.Count > 0 ? null : L["Scan_RemovableNone"]));
    }

    private Task PickFolderAsync()
    {
        var folders = _dialogs.PickFolders(L["Scan_PickFolderTitle"]);
        return folders.Count > 0 ? StartAsync(ScanType.Custom, folders.Take(ScanRequest.MaxTargets).ToList()) : Task.CompletedTask;
    }

    private Task PickFileAsync()
    {
        var file = _dialogs.PickFile(L["Scan_PickFileTitle"]);
        return file is not null ? StartAsync(ScanType.SingleFile, [file]) : Task.CompletedTask;
    }

    private void Apply(ScanProgress p)
    {
        if (Progress is { } current && current.ScanId != p.ScanId && current.IsFinished == false && p.UpdatedAt < current.UpdatedAt)
        {
            return;
        }

        Progress = p;
        _startedAt = p.StartedAt ?? _startedAt ?? p.UpdatedAt;
        IsRunning = !p.IsFinished;
        HasResult = p.IsFinished;
        FilesText = p.FilesScanned.ToString("N0", L.Culture);
        ThreatsText = p.ThreatsFound.ToString(L.Culture);
        SuspiciousText = p.SuspiciousFound.ToString(L.Culture);
        ErrorsText = p.ErrorsCount.ToString(L.Culture);
        VolumeText = Verdicts.Size(p.BytesScanned);
        ElapsedText = Verdicts.Duration((p.IsFinished ? p.UpdatedAt : DateTime.UtcNow) - (_startedAt ?? p.UpdatedAt));
        CurrentTarget = p.IsFinished ? null : p.CurrentTarget;

        var typeText = L["ScanType_" + p.ScanType];
        StatusTone = p.IsFinished ? Verdicts.ScanTone(p.Status, p.ThreatsFound) : Tone.Info;
        (StatusTitle, StatusDetail) = p.Status switch
        {
            ScanStatus.Pending or ScanStatus.Queued => (L.Format("Scan_Preparing", typeText), L["Scan_PreparingDetail"]),
            ScanStatus.Running => (L.Format("Scan_Running", typeText), L["Scan_RunningDetail"]),
            ScanStatus.Cancelled => (L["Scan_Cancelled"], L["Scan_CancelledDetail"]),
            ScanStatus.Failed => (L["Scan_Failed"], L["Scan_FailedDetail"]),
            _ when p.ThreatsFound > 0 => (L.Format("Scan_DoneThreats", p.ThreatsFound), L["Scan_DoneThreatsDetail"]),
            _ when p.SuspiciousFound > 0 => (L.Format("Scan_DoneSuspicious", p.SuspiciousFound), L["Scan_DoneSuspiciousDetail"]),
            ScanStatus.CompletedWithWarnings => (L["Scan_DoneWarnings"], L.Format("Scan_DoneWarningsDetail", p.ErrorsCount)),
            _ => (L["Scan_DoneClean"], L["Scan_DoneCleanDetail"]),
        };
    }
}

public sealed record ThreatItem(string Time, string Name, string VerdictText, Tone VerdictTone, string Severity, string Path, string Confidence, string ActionText, Tone ActionTone);

/// <summary>Centre des menaces : détections et soupçons réellement enregistrés par le service (threats.list).</summary>
public sealed partial class ThreatCenterViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<ThreatItem> Threats { get; } = [];

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    [ObservableProperty]
    public partial string SummaryText { get; set; } = string.Empty;

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType is NotificationTypes.ThreatDetected or NotificationTypes.QuarantineRestored)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var result = await Connection.SendAsync<PagedResult<ThreatSummaryDto>>(Operations.ThreatsList, new PageRequest(1, 100), cancellationToken);
        TotalCount = result.TotalCount;
        Threats.Clear();
        foreach (var t in result.Items)
        {
            Threats.Add(new ThreatItem(
                t.DetectedAt.ToLocalTime().ToString("g", L.Culture),
                t.ThreatName,
                Verdicts.Text(t.Status),
                Verdicts.ToneOf(t.Status),
                Verdicts.Severity(t.Severity),
                t.FilePath,
                t.ConfidenceScore.ToString("P0", L.Culture),
                Verdicts.Action(t.ActionTaken),
                t.ActionTaken == "Quarantined" ? Tone.Success : Tone.Neutral));
        }

        var detected = result.Items.Count(t => t.Status == DetectionStatus.Detected);
        SummaryText = L.Format("Threats_Summary", detected, result.Items.Count - detected);
    }
}

public sealed partial class QuarantineDisplayItem(QuarantineItem item, LocalizationManager l) : ObservableObject
{
    public Guid Id => item.Id;

    public string Time => item.CreatedAt.ToLocalTime().ToString("g", l.Culture);

    public string ThreatName => item.ThreatName;

    public string OriginalPath => item.OriginalPath;

    public string Details => $"{Verdicts.Size(item.FileSize)} · SHA-256 {item.Sha256[..16]}…";

    public string StatusText => l["QuarantineStatus_" + item.Status];

    public Tone StatusTone => item.Status switch
    {
        QuarantineStatus.Isolated => Tone.Info,
        QuarantineStatus.Restored => Tone.Warning,
        QuarantineStatus.Failed => Tone.Danger,
        _ => Tone.Neutral,
    };

    public bool CanAct => item.Status == QuarantineStatus.Isolated;
}

/// <summary>Demande de confirmation affichée dans la page (jamais d'action destructive sans confirmation).</summary>
public sealed record ConfirmationRequest(string Title, string Message, string ConfirmText, Tone Tone, Func<Task> OnConfirm);

/// <summary>
/// Quarantaine : métadonnées réelles et opérations contrôlées par le service. La restauration
/// déclenche une nouvelle analyse ; si le fichier est toujours détecté, une seconde confirmation
/// explicite est demandée. Ces opérations exigent un compte administrateur.
/// </summary>
public sealed partial class QuarantineViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<QuarantineDisplayItem> Items { get; } = [];

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    [ObservableProperty]
    public partial int IsolatedCount { get; set; }

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial ConfirmationRequest? Confirmation { get; set; }

    [ObservableProperty]
    public partial string? ResultMessage { get; set; }

    [ObservableProperty]
    public partial Tone ResultTone { get; set; } = Tone.Success;

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType is NotificationTypes.ThreatQuarantined or NotificationTypes.QuarantineRestored)
        {
            _ = RefreshAsync();
        }
    }

    [RelayCommand]
    private void Restore(QuarantineDisplayItem item) =>
        Confirmation = new ConfirmationRequest(
            L["Quarantine_RestoreTitle"],
            L.Format("Quarantine_RestoreMessage", item.ThreatName, item.OriginalPath),
            L["Quarantine_Restore"],
            Tone.Warning,
            () => RestoreAsync(item, force: false));

    [RelayCommand]
    private void Delete(QuarantineDisplayItem item) =>
        Confirmation = new ConfirmationRequest(
            L["Quarantine_DeleteTitle"],
            L.Format("Quarantine_DeleteMessage", item.ThreatName),
            L["Quarantine_Delete"],
            Tone.Danger,
            () => RunAsync(Operations.QuarantineDelete, new QuarantineItemRequest(item.Id)));

    [RelayCommand]
    private async Task ConfirmAsync()
    {
        var pending = Confirmation;
        Confirmation = null;
        if (pending is not null)
        {
            await pending.OnConfirm();
        }
    }

    [RelayCommand]
    private void CancelConfirmation() => Confirmation = null;

    public Task RestoreAsync(QuarantineDisplayItem item, bool force) => RunAsync(Operations.QuarantineRestore, new QuarantineItemRequest(item.Id, force), item);

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        var items = await Connection.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, cancellationToken);
        TotalCount = items.Count;
        IsolatedCount = items.Count(i => i.Status == QuarantineStatus.Isolated);
        Items.Clear();
        foreach (var i in items)
        {
            Items.Add(new QuarantineDisplayItem(i, L));
        }
    }

    private async Task RunAsync(string operation, QuarantineItemRequest request, QuarantineDisplayItem? item = null)
    {
        ResultMessage = null;
        try
        {
            var result = await Connection.SendAsync<QuarantineOperationResult>(operation, request);
            if (result.RequiresConfirmation && item is not null)
            {
                Confirmation = new ConfirmationRequest(
                    L["Quarantine_StillDetectedTitle"],
                    L.Format("Quarantine_StillDetectedMessage", item.ThreatName),
                    L["Quarantine_RestoreAnyway"],
                    Tone.Danger,
                    () => RestoreAsync(item, force: true));
                return;
            }

            ResultTone = result.Succeeded ? Tone.Success : Tone.Danger;
            ResultMessage = result.Succeeded && result.RestoredPath is not null
                ? L.Format("Quarantine_RestoredTo", result.RestoredPath)
                : result.Message;
        }
        catch (AgentRequestException ex)
        {
            ResultTone = Tone.Danger;
            ResultMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Quarantine_AdminRequired"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            ResultTone = Tone.Danger;
            ResultMessage = L["Error_NotConnected"];
        }

        await RefreshAsync();
    }
}

public sealed record ScanHistoryRow(Guid ScanId, string Time, string TypeText, string OriginText, string StatusText, Tone StatusTone, string FilesText, string ThreatsText, string VerdictText, Tone VerdictTone);

public sealed record FindingRow(string FilePath, string VerdictText, Tone VerdictTone, string ThreatName, string ActionText, string Details, string Reasons);

/// <summary>Rapports : historique des analyses (scans.list) et rapport détaillé exportable (scans.report).</summary>
public sealed partial class ReportsViewModel(AgentConnection connection, IFileDialogs dialogs) : PageViewModel(connection)
{
    private ScanReportDto? _report;

    public ObservableCollection<ScanHistoryRow> Scans { get; } = [];

    public ObservableCollection<FindingRow> Findings { get; } = [];

    public ObservableCollection<InfoLine> ReportInfo { get; } = [];

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    [ObservableProperty]
    public partial ScanHistoryRow? SelectedScan { get; set; }

    [ObservableProperty]
    public partial string ReportTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool HasReport { get; set; }

    [ObservableProperty]
    public partial string FindingsCaption { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? ExportMessage { get; set; }

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType == NotificationTypes.ScanCompleted)
        {
            _ = RefreshAsync();
        }
    }

    partial void OnSelectedScanChanged(ScanHistoryRow? value)
    {
        if (value is not null)
        {
            _ = LoadReportAsync(value.ScanId);
        }
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        if (_report is null)
        {
            return;
        }

        var path = dialogs.PickSaveFile(L["Reports_ExportTitle"], $"upline-rapport-{_report.Scan.CreatedAt.ToLocalTime():yyyyMMdd-HHmm}.html", "HTML (*.html)|*.html");
        if (path is null)
        {
            return;
        }

        await File.WriteAllTextAsync(path, ReportHtml.Build(_report, L), Encoding.UTF8);
        ExportMessage = L.Format("Reports_Exported", path);
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var result = await Connection.SendAsync<PagedResult<ScanHistoryItemDto>>(Operations.ScansList, new PageRequest(1, 50), cancellationToken);
        TotalCount = result.TotalCount;
        var selected = SelectedScan?.ScanId;
        Scans.Clear();
        foreach (var s in result.Items)
        {
            Scans.Add(new ScanHistoryRow(
                s.ScanId,
                s.CreatedAt.ToLocalTime().ToString("g", L.Culture),
                L["ScanType_" + s.ScanType],
                L["ScanOrigin_" + s.Origin],
                Verdicts.ScanStatusText(s.Status),
                Verdicts.ScanTone(s.Status, s.ThreatsFound),
                s.FilesScanned.ToString("N0", L.Culture),
                s.ThreatsFound.ToString(L.Culture),
                Verdicts.Text(s.Verdict),
                Verdicts.ToneOf(s.Verdict)));
        }

        SelectedScan = Scans.FirstOrDefault(s => s.ScanId == selected) ?? Scans.FirstOrDefault();
        if (SelectedScan is not null)
        {
            await LoadReportAsync(SelectedScan.ScanId);
        }
    }

    private async Task LoadReportAsync(Guid scanId)
    {
        try
        {
            var report = await Connection.SendAsync<ScanReportDto>(Operations.ScansReport, new ScanIdRequest(scanId));
            _report = report;
            ExportMessage = null;
            var s = report.Scan;
            ReportTitle = L.Format("Reports_DetailTitle", L["ScanType_" + s.ScanType], s.CreatedAt.ToLocalTime().ToString("g", L.Culture));
            ReportInfo.Clear();
            ReportInfo.Add(new InfoLine(L["Reports_Status"], Verdicts.ScanStatusText(s.Status)));
            ReportInfo.Add(new InfoLine(L["Reports_Verdict"], Verdicts.Text(s.Verdict)));
            ReportInfo.Add(new InfoLine(L["Reports_RequestedBy"], $"{s.RequestedBy} · {L["ScanOrigin_" + s.Origin]}"));
            ReportInfo.Add(new InfoLine(L["Reports_Duration"], Verdicts.Duration(TimeSpan.FromMilliseconds(report.DurationMs))));
            ReportInfo.Add(new InfoLine(L["Reports_Files"], L.Format("Reports_FilesValue", s.FilesScanned, Verdicts.Size(report.BytesScanned))));
            ReportInfo.Add(new InfoLine(L["Reports_Results"], L.Format("Reports_ResultsValue", s.ThreatsFound, report.Findings.Count(f => f.Verdict == DetectionStatus.Suspicious), s.ErrorsCount)));
            ReportInfo.Add(new InfoLine(L["Reports_Signatures"], report.SignaturesVersion ?? "—"));
            ReportInfo.Add(new InfoLine(L["Reports_Engines"], string.IsNullOrEmpty(report.EnginesUsed) ? "—" : report.EnginesUsed));
            if (report.Targets.Count > 0)
            {
                ReportInfo.Add(new InfoLine(L["Reports_Targets"], string.Join(Environment.NewLine, report.Targets)));
            }

            Findings.Clear();
            foreach (var f in report.Findings)
            {
                Findings.Add(new FindingRow(
                    f.FilePath,
                    Verdicts.Text(f.Verdict),
                    Verdicts.ToneOf(f.Verdict),
                    f.ThreatName ?? "—",
                    Verdicts.Action(f.ActionTaken),
                    f.Sha256 is null ? Verdicts.Size(f.FileSize) : $"{Verdicts.Size(f.FileSize)} · SHA-256 {f.Sha256[..16]}…",
                    string.Join(Environment.NewLine, f.Reasons.Select(r => "• " + r))));
            }

            FindingsCaption = report.FindingsTotal == 0
                ? L["Reports_NoFindings"]
                : L.Format("Reports_FindingsCount", report.FindingsTotal);
            HasReport = true;
        }
        catch (Exception ex) when (ex is AgentRequestException or IOException or TimeoutException)
        {
            ErrorMessage = ex.Message;
        }
    }
}

/// <summary>Export HTML autonome d'un rapport (aucune ressource externe, contenu échappé).</summary>
internal static class ReportHtml
{
    public static string Build(ScanReportDto r, LocalizationManager l)
    {
        static string E(string? v) => WebUtility.HtmlEncode(v ?? "—");
        var s = r.Scan;
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"").Append(l.Culture.TwoLetterISOLanguageName).Append("\"><head><meta charset=\"utf-8\"><title>")
          .Append(E(ProductInfo.ProductName)).Append(" — ").Append(E(l["Nav_Reports"])).Append("</title><style>")
          .Append("body{font-family:Segoe UI,Arial,sans-serif;color:#0f172a;margin:32px;background:#f8fafc}h1{color:#0EA5EA;margin:0}")
          .Append(".card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin-top:16px}")
          .Append("table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:8px;border-bottom:1px solid #e2e8f0;vertical-align:top;font-size:13px}")
          .Append(".d{color:#DC2626;font-weight:600}.s{color:#F59E0B;font-weight:600}.c{color:#14B8A6;font-weight:600}small{color:#64748b}</style></head><body>");
        sb.Append("<h1>").Append(E(ProductInfo.ProductName)).Append("</h1><small>").Append(E(ProductInfo.Publisher)).Append(" · ")
          .Append(E(ProductInfo.ReleaseName)).Append("</small>");
        sb.Append("<div class=\"card\"><h2>").Append(E(l.Format("Reports_DetailTitle", l["ScanType_" + s.ScanType], s.CreatedAt.ToLocalTime().ToString("g", l.Culture)))).Append("</h2><table>");
        void Row(string k, string? v) => sb.Append("<tr><th>").Append(E(k)).Append("</th><td>").Append(E(v)).Append("</td></tr>");
        Row(l["Reports_Status"], l["ScanStatus_" + s.Status]);
        Row(l["Reports_Verdict"], s.Verdict is null ? null : l["Verdict_" + s.Verdict]);
        Row(l["Reports_RequestedBy"], s.RequestedBy);
        Row(l["Reports_Duration"], TimeSpan.FromMilliseconds(r.DurationMs).ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture));
        Row(l["Reports_Files"], s.FilesScanned.ToString("N0", l.Culture));
        Row(l["Reports_Results"], l.Format("Reports_ResultsValue", s.ThreatsFound, r.Findings.Count(f => f.Verdict == DetectionStatus.Suspicious), s.ErrorsCount));
        Row(l["Reports_Signatures"], r.SignaturesVersion);
        Row(l["Reports_Engines"], r.EnginesUsed);
        Row(l["Reports_Targets"], string.Join(", ", r.Targets));
        sb.Append("</table></div><div class=\"card\"><h2>").Append(E(l["Reports_FindingsTitle"])).Append("</h2><table><tr><th>")
          .Append(E(l["Reports_File"])).Append("</th><th>").Append(E(l["Reports_Verdict"])).Append("</th><th>").Append(E(l["Reports_Action"])).Append("</th><th>")
          .Append(E(l["Reports_Reasons"])).Append("</th></tr>");
        foreach (var f in r.Findings)
        {
            var css = f.Verdict switch { DetectionStatus.Detected => "d", DetectionStatus.Suspicious => "s", _ => string.Empty };
            sb.Append("<tr><td>").Append(E(f.FilePath)).Append("<br><small>").Append(E(f.Sha256)).Append("</small></td><td class=\"").Append(css).Append("\">")
              .Append(E(l["Verdict_" + f.Verdict])).Append("<br><small>").Append(E(f.ThreatName)).Append("</small></td><td>")
              .Append(E(string.IsNullOrEmpty(f.ActionTaken) ? null : l["ThreatAction_" + f.ActionTaken])).Append("</td><td>")
              .Append(string.Join("<br>", f.Reasons.Select(E))).Append("</td></tr>");
        }

        if (r.Findings.Count == 0)
        {
            sb.Append("<tr><td colspan=\"4\" class=\"c\">").Append(E(l["Reports_NoFindings"])).Append("</td></tr>");
        }

        sb.Append("</table></div><p><small>").Append(E(l.Format("Reports_GeneratedAt", DateTime.Now.ToString("g", l.Culture)))).Append("</small></p></body></html>");
        return sb.ToString();
    }
}

public sealed record ChoiceOption<T>(T Value, string Label);

/// <summary>Édition de l'analyse planifiée (schedule.get / schedule.update, administrateur).</summary>
public sealed partial class ScheduleEditor : ObservableObject
{
    private readonly AgentConnection _connection;
    private Guid _id;

    public ScheduleEditor(AgentConnection connection)
    {
        _connection = connection;
        var l = LocalizationManager.Instance;
        Frequencies = [new(ScheduleFrequency.Daily, l["Schedule_Daily"]), new(ScheduleFrequency.Weekly, l["Schedule_Weekly"])];
        Days = Enum.GetValues<DayOfWeek>().Select(d => new ChoiceOption<DayOfWeek>(d, l.Culture.DateTimeFormat.GetDayName(d))).ToList();
        ScanTypes = [new(ScanType.Quick, l["ScanType_Quick"]), new(ScanType.Full, l["ScanType_Full"])];
        SelectedFrequency = Frequencies[1];
        SelectedDay = Days[0];
        SelectedScanType = ScanTypes[0];
    }

    public IReadOnlyList<ChoiceOption<ScheduleFrequency>> Frequencies { get; }

    public IReadOnlyList<ChoiceOption<DayOfWeek>> Days { get; }

    public IReadOnlyList<ChoiceOption<ScanType>> ScanTypes { get; }

    [ObservableProperty]
    public partial bool IsAvailable { get; set; }

    /// <summary>Planification non incluse dans l'édition du poste (FREE).</summary>
    [ObservableProperty]
    public partial bool IsLicenseRequired { get; set; }

    [ObservableProperty]
    public partial bool IsEnabled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWeekly))]
    public partial ChoiceOption<ScheduleFrequency> SelectedFrequency { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<DayOfWeek> SelectedDay { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<ScanType> SelectedScanType { get; set; }

    [ObservableProperty]
    public partial string Time { get; set; } = "12:30";

    [ObservableProperty]
    public partial string NextRunText { get; set; } = "—";

    [ObservableProperty]
    public partial string LastRunText { get; set; } = "—";

    [ObservableProperty]
    public partial string? Message { get; set; }

    [ObservableProperty]
    public partial Tone MessageTone { get; set; } = Tone.Success;

    public bool IsWeekly => SelectedFrequency.Value == ScheduleFrequency.Weekly;

    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        var license = await _connection.SendAsync<Contracts.Licensing.LicenseStatusDto>(Operations.LicenseGet, null, cancellationToken);
        IsLicenseRequired = !license.Allows(Contracts.Licensing.LicenseFeature.ScheduledScans);
        var list = await _connection.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, cancellationToken);
        if (!IsLicenseRequired && list.FirstOrDefault() is { } s)
        {
            Apply(s);
            IsAvailable = true;
        }
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        var l = LocalizationManager.Instance;
        var request = new ScheduledScanUpdateRequest(_id, SelectedFrequency.Value, IsWeekly ? SelectedDay.Value : null, Time.Trim(), IsEnabled, SelectedScanType.Value);
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            MessageTone = Tone.Danger;
            Message = string.Join(" ", errors);
            return;
        }

        try
        {
            Apply(await _connection.SendAsync<ScheduledScanDto>(Operations.ScheduleUpdate, request));
            MessageTone = Tone.Success;
            Message = l["Schedule_Saved"];
        }
        catch (AgentRequestException ex)
        {
            MessageTone = Tone.Danger;
            Message = ex.ErrorCode switch
            {
                ErrorCodes.AccessDenied => l["Schedule_AdminRequired"],
                ErrorCodes.LicenseRequired => l["Schedule_LicenseRequired"],
                _ => ex.Message,
            };
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            MessageTone = Tone.Danger;
            Message = l["Error_NotConnected"];
        }
    }

    private void Apply(ScheduledScanDto s)
    {
        var l = LocalizationManager.Instance;
        _id = s.Id;
        IsEnabled = s.IsEnabled;
        SelectedFrequency = Frequencies.First(f => f.Value == s.Frequency);
        SelectedDay = Days.First(d => d.Value == (s.Day ?? DayOfWeek.Sunday));
        SelectedScanType = ScanTypes.FirstOrDefault(t => t.Value == s.ScanType) ?? ScanTypes[0];
        Time = s.Time;
        NextRunText = s.NextRunAt?.ToLocalTime().ToString("f", l.Culture) ?? l["Schedule_NotPlanned"];
        LastRunText = s.LastRunAt?.ToLocalTime().ToString("g", l.Culture) ?? l["Common_Never"];
    }
}
