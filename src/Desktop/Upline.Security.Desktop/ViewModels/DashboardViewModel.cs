using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Desktop.Infrastructure;

namespace Upline.Security.Desktop.ViewModels;

/// <summary>Tableau de bord : toutes les valeurs proviennent de health.get (données réelles du service).</summary>
public sealed partial class DashboardViewModel(AgentConnection connection, Action<string> navigate, Func<Task> startQuickScan) : PageViewModel(connection)
{
    public ObservableCollection<ModuleItem> Modules { get; } = [];

    public ObservableCollection<ActivityItem> RecentActivity { get; } = [];

    public ObservableCollection<InfoLine> SystemInfo { get; } = [];

    [ObservableProperty]
    public partial string ProtectionTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string ProtectionDescription { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone ProtectionTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial string ServiceStatus { get; set; } = "—";

    [ObservableProperty]
    public partial string Uptime { get; set; } = "—";

    [ObservableProperty]
    public partial string EnginesText { get; set; } = "—";

    [ObservableProperty]
    public partial string EnginesDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string SignaturesText { get; set; } = "—";

    [ObservableProperty]
    public partial string SignaturesDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string LastScanText { get; set; } = "—";

    [ObservableProperty]
    public partial string LastScanDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string ThreatsText { get; set; } = "—";

    [ObservableProperty]
    public partial string ModulesSummary { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string CheckedAtText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string SessionText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? ActiveScanText { get; set; }

    [ObservableProperty]
    public partial bool IsScanRunning { get; set; }

    [ObservableProperty]
    public partial string LicenseTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string LicenseDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string LicenseStateText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone LicenseTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial bool HasLicenseInfo { get; set; }

    [RelayCommand]
    private Task QuickScanAsync() => startQuickScan();

    [RelayCommand]
    private void OpenScan() => navigate("scan");

    [RelayCommand]
    private void OpenHistory() => navigate("history");

    [RelayCommand]
    private void OpenProtection() => navigate("protection");

    [RelayCommand]
    private void OpenLicense() => navigate("license");

    public override void OnNotification(LocalNotification notification)
    {
        if (notification.EventType is NotificationTypes.EngineHealthChanged or NotificationTypes.ProtectionStateChanged or NotificationTypes.ScanStarted or NotificationTypes.ScanCompleted or NotificationTypes.LicenseChanged)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var report = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        Apply(report);
    }

    private void Apply(HealthReport r)
    {
        var culture = L.Culture;

        (ProtectionTitle, ProtectionDescription, ProtectionTone) = r.ProtectionLevel switch
        {
            ProtectionLevel.Active => (L["Dashboard_ProtectionActive"], L["Dashboard_ProtectionActiveDesc"], Tone.Success),
            ProtectionLevel.Partial => (L["Dashboard_ProtectionPartial"], L["Dashboard_ProtectionPartialDesc"], Tone.Warning),
            _ => (L["Dashboard_ProtectionNotAvailable"], L["Dashboard_ProtectionNotAvailableDesc"], Tone.Neutral),
        };

        ServiceStatus = L["Dashboard_ServiceRunning"];
        var uptime = r.CheckedAt - r.StartedAt;
        Uptime = L.Format("Dashboard_Uptime", FormatDuration(uptime));

        var engines = r.Modules.Where(m => m.Category == ModuleCategory.Detection).ToList();
        EnginesText = $"{engines.Count(m => m.Status == ModuleStatus.Healthy)} / {engines.Count}";
        EnginesDetail = engines.Any(m => m.Status != ModuleStatus.Healthy)
            ? L.Format("Dashboard_EnginesDetailPartial", string.Join(", ", engines.Where(m => m.Status != ModuleStatus.Healthy).Select(m => ModuleItem.From(m).Name)))
            : L["Dashboard_EnginesDetail"];
        SignaturesText = r.SignaturesVersion ?? L["Common_None"];
        SignaturesDetail = r.DetectionContent is { } content
            ? L.Format("Dashboard_SignaturesCount", content.SignatureCount, content.YaraRuleCount)
            : L["Dashboard_SignaturesDetail"];
        IsScanRunning = r.ActiveScan is { IsFinished: false };
        ActiveScanText = r.ActiveScan is { IsFinished: false } active
            ? L.Format("Dashboard_ActiveScan", L["ScanType_" + active.ScanType], active.FilesScanned)
            : null;
        ThreatsText = r.ThreatsDetectedTotal.ToString(culture);

        if (r.LastScan is { } scan)
        {
            LastScanText = (scan.CompletedAt ?? scan.CreatedAt).ToLocalTime().ToString("g", culture);
            LastScanDetail = L.Format("Dashboard_LastScanDetail", L["ScanType_" + scan.ScanType], scan.FilesScanned, scan.ThreatsFound);
        }
        else
        {
            LastScanText = L["Common_Never"];
            LastScanDetail = L["Dashboard_NoScanYet"];
        }

        Modules.Clear();
        foreach (var module in r.Modules)
        {
            Modules.Add(ModuleItem.From(module));
        }

        var healthy = r.Modules.Count(m => m.Status == ModuleStatus.Healthy);
        var unavailable = r.Modules.Count(m => m.Status == ModuleStatus.Unavailable);
        ModulesSummary = L.Format("Dashboard_ModulesSummary", healthy, r.Modules.Count, unavailable);

        RecentActivity.Clear();
        foreach (var entry in r.RecentActivity.Take(6))
        {
            RecentActivity.Add(ActivityItem.From(entry));
        }

        var p = r.Platform;
        SystemInfo.Clear();
        SystemInfo.Add(new InfoLine(L["System_Os"], p.ProductName ?? p.OsDescription));
        SystemInfo.Add(new InfoLine(L["System_Version"], string.Join(" · ", new[] { p.DisplayVersion, p.BuildNumber is null ? null : $"build {p.BuildNumber}" }.Where(s => s is not null))));
        SystemInfo.Add(new InfoLine(L["System_Type"], L["ProductType_" + p.ProductType]));
        SystemInfo.Add(new InfoLine(L["System_Machine"], $"{p.MachineName} ({p.Architecture})"));
        SystemInfo.Add(new InfoLine(L["System_Runtime"], p.RuntimeVersion));
        SystemInfo.Add(new InfoLine(L["System_Database"], r.Database.IsAvailable ? L.Format("System_DatabaseOk", r.Database.SchemaVersion ?? "—") : r.Database.Message));
        SystemInfo.Add(new InfoLine(L["System_Agent"], $"{r.AgentVersion} · {r.ReleaseName} · {r.Edition}"));

        HasLicenseInfo = r.License is not null;
        if (r.License is { } lic)
        {
            LicenseTitle = L.Format("Dashboard_LicenseTitle", r.Edition);
            LicenseStateText = L["LicenseState_" + lic.State];
            LicenseTone = LicenseViewModel.ToneOf(lic.State);
            LicenseDetail = lic.State switch
            {
                Contracts.Licensing.LicenseState.Trial => L.Format("Dashboard_LicenseTrial", lic.DaysRemaining ?? 0),
                Contracts.Licensing.LicenseState.Active => L.Format("Dashboard_LicenseActive", lic.ExpiresAt?.ToLocalTime().ToString("d", culture) ?? "—"),
                Contracts.Licensing.LicenseState.ExpiringSoon or Contracts.Licensing.LicenseState.GracePeriod => L.Format("Dashboard_LicenseExpiring", lic.DaysRemaining ?? 0),
                _ => L["Dashboard_LicenseFree"],
            };
        }

        CheckedAtText = L.Format("Dashboard_CheckedAt", r.CheckedAt.ToLocalTime().ToString("T", culture));
        SessionText = r.Client.IsAdministrator
            ? L.Format("Dashboard_SessionAdmin", r.Client.UserName)
            : L.Format("Dashboard_SessionStandard", r.Client.UserName);
    }

    private static string FormatDuration(TimeSpan span)
    {
        if (span.TotalDays >= 1)
        {
            return L.Format("Duration_DaysHours", (int)span.TotalDays, span.Hours);
        }

        return span.TotalHours >= 1
            ? L.Format("Duration_HoursMinutes", (int)span.TotalHours, span.Minutes)
            : L.Format("Duration_Minutes", Math.Max(0, (int)span.TotalMinutes));
    }
}
