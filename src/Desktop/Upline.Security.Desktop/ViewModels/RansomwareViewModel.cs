using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

public sealed record PathRow(string Path, string Detail, bool Exists);

public sealed record RansomwareIncidentRow(
    string Time,
    string Process,
    string ProcessPath,
    string Summary,
    string Indicators,
    string ActionText,
    Tone ActionTone,
    string Message,
    string Samples);

/// <summary>
/// Anti-ransomware : état réel de la surveillance noyau, incidents (processus bloqués), dossiers protégés,
/// applications de confiance et politique de réponse (ransomware.get / ransomware.configure).
/// </summary>
public sealed partial class RansomwareViewModel(AgentConnection connection, IFileDialogs dialogs) : PageViewModel(connection)
{
    private IReadOnlyList<string> _suggested = [];

    public ObservableCollection<PathRow> Folders { get; } = [];

    public ObservableCollection<PathRow> TrustedApps { get; } = [];

    public ObservableCollection<RansomwareIncidentRow> Incidents { get; } = [];

    public IReadOnlyList<ChoiceOption<RansomwareAction>> Actions { get; } =
        Enum.GetValues<RansomwareAction>().Select(a => new ChoiceOption<RansomwareAction>(a, LocalizationManager.Instance["RansomwareAction_" + a])).ToList();

    public IReadOnlyList<ChoiceOption<RansomwareSensitivity>> Sensitivities { get; } =
        Enum.GetValues<RansomwareSensitivity>().Select(s => new ChoiceOption<RansomwareSensitivity>(s, LocalizationManager.Instance["RansomwareSensitivity_" + s])).ToList();

    [ObservableProperty]
    public partial string StatusTitle { get; set; } = "—";

    [ObservableProperty]
    public partial string StatusDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone StatusTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial string MonitoringSince { get; set; } = "—";

    [ObservableProperty]
    public partial string FoldersCount { get; set; } = "0";

    [ObservableProperty]
    public partial string DecoysCount { get; set; } = "0";

    [ObservableProperty]
    public partial string EventsCount { get; set; } = "0";

    [ObservableProperty]
    public partial string BlockedCount { get; set; } = "0";

    [ObservableProperty]
    public partial bool HasIncidents { get; set; }

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial bool Enabled { get; set; }

    [ObservableProperty]
    public partial bool DecoyFiles { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<RansomwareAction>? SelectedAction { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<RansomwareSensitivity>? SelectedSensitivity { get; set; }

    [ObservableProperty]
    public partial bool HasSuggestions { get; set; }

    [ObservableProperty]
    public partial string? SettingsMessage { get; set; }

    [ObservableProperty]
    public partial Tone SettingsTone { get; set; } = Tone.Success;

    [ObservableProperty]
    public partial string? AlertMessage { get; set; }

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType == NotificationTypes.RansomwareBlocked)
        {
            var incident = notification.PayloadJson is null ? null : PipeProtocol.Deserialize<RansomwareIncidentDto>(notification.PayloadJson);
            if (incident is not null)
            {
                AlertMessage = L.Format(incident.ProcessStopped ? "Ransomware_AlertBlocked" : "Ransomware_AlertDetected", incident.ProcessName, incident.FilesAffected);
            }

            _ = RefreshAsync();
        }
        else if (notification?.EventType is NotificationTypes.EngineHealthChanged or NotificationTypes.ProtectionStateChanged)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        Apply(await Connection.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet, null, cancellationToken), updateSettings: true);
    }

    [RelayCommand]
    private void AddFolder()
    {
        foreach (var folder in dialogs.PickFolders(L["Ransomware_PickFolder"]))
        {
            AddFolderRow(folder);
        }
    }

    [RelayCommand]
    private void AddSuggested()
    {
        foreach (var folder in _suggested)
        {
            AddFolderRow(folder);
        }
    }

    [RelayCommand]
    private void RemoveFolder(PathRow? row)
    {
        if (row is not null)
        {
            Folders.Remove(row);
            FoldersCount = Folders.Count.ToString(L.Culture);
        }
    }

    [RelayCommand]
    private void AddTrustedApp()
    {
        if (dialogs.PickFile(L["Ransomware_PickApp"]) is { } file && !TrustedApps.Any(a => string.Equals(a.Path, file, StringComparison.OrdinalIgnoreCase)))
        {
            TrustedApps.Add(new PathRow(file, Path.GetFileName(file), File.Exists(file)));
        }
    }

    [RelayCommand]
    private void RemoveTrustedApp(PathRow? row)
    {
        if (row is not null)
        {
            TrustedApps.Remove(row);
        }
    }

    [RelayCommand]
    private void DismissAlert() => AlertMessage = null;

    /// <summary>Remplace les dossiers protégés (outil de capture : démonstration réelle).</summary>
    public void SetFolders(IEnumerable<string> folders)
    {
        Folders.Clear();
        foreach (var folder in folders)
        {
            AddFolderRow(folder);
        }
    }

    [RelayCommand]
    public async Task SaveAsync()
    {
        var settings = new RansomwareSettingsDto(
            Enabled,
            SelectedAction?.Value ?? RansomwareAction.Block,
            SelectedSensitivity?.Value ?? RansomwareSensitivity.Balanced,
            Folders.Select(f => f.Path).ToList(),
            TrustedApps.Select(a => a.Path).ToList(),
            DecoyFiles);
        var errors = settings.Validate();
        if (errors.Count > 0)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = string.Join(" ", errors);
            return;
        }

        try
        {
            await Connection.SendAsync<RansomwareSettingsDto>(Operations.RansomwareConfigure, settings);
            Apply(await Connection.SendAsync<RansomwareOverviewDto>(Operations.RansomwareGet), updateSettings: true);
            SettingsTone = Tone.Success;
            SettingsMessage = L["Ransomware_SettingsSaved"];
        }
        catch (AgentRequestException ex)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Ransomware_AdminRequired"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = L["Error_NotConnected"];
        }
    }

    private void AddFolderRow(string folder)
    {
        if (!Folders.Any(f => string.Equals(f.Path, folder, StringComparison.OrdinalIgnoreCase)))
        {
            var exists = Directory.Exists(folder);
            Folders.Add(new PathRow(folder, exists ? string.Empty : L["Ransomware_FolderMissing"], exists));
            FoldersCount = Folders.Count.ToString(L.Culture);
        }
    }

    private void Apply(RansomwareOverviewDto overview, bool updateSettings)
    {
        var culture = L.Culture;
        (StatusTitle, StatusTone) = overview.Status switch
        {
            ModuleStatus.Healthy => (L["Ransomware_StatusActive"], Tone.Success),
            ModuleStatus.Degraded when !overview.Settings.Enabled => (L["Ransomware_StatusDisabled"], Tone.Warning),
            ModuleStatus.Unavailable => (L["Ransomware_StatusUnavailable"], Tone.Neutral),
            _ => (L["Ransomware_StatusFaulted"], Tone.Danger),
        };
        StatusDetail = overview.StatusMessage;
        MonitoringSince = overview.Statistics.MonitoringSince?.ToLocalTime().ToString("g", culture) ?? "—";
        DecoysCount = overview.Statistics.DecoysInPlace.ToString(culture);
        EventsCount = overview.Statistics.EventsAnalyzed.ToString("N0", culture);
        BlockedCount = overview.Statistics.ProcessesBlocked.ToString(culture);
        _suggested = overview.SuggestedFolders;
        HasSuggestions = _suggested.Count > 0;

        if (updateSettings)
        {
            var s = overview.Settings;
            Enabled = s.Enabled;
            DecoyFiles = s.DecoyFiles;
            SelectedAction = Actions.First(a => a.Value == s.Action);
            SelectedSensitivity = Sensitivities.First(x => x.Value == s.Sensitivity);
            SetFolders(s.ProtectedFolders);
            TrustedApps.Clear();
            foreach (var app in s.TrustedApplications)
            {
                TrustedApps.Add(new PathRow(app, Path.GetFileName(app), File.Exists(app)));
            }
        }

        FoldersCount = overview.Settings.ProtectedFolders.Count.ToString(culture);
        Incidents.Clear();
        foreach (var i in overview.Incidents)
        {
            var (actionText, tone) = i.ProcessStopped
                ? (L["Ransomware_ActionBlocked"], Tone.Success)
                : (L["Ransomware_ActionAlert"], Tone.Danger);
            Incidents.Add(new RansomwareIncidentRow(
                i.DetectedAt.ToLocalTime().ToString("g", culture),
                $"{i.ProcessName} (PID {i.ProcessId})",
                i.ProcessPath ?? string.Empty,
                L.Format("Ransomware_IncidentSummary", i.FilesAffected, i.Score),
                string.Join(" · ", i.Indicators.Select(x => L["RansomwareIndicator_" + x])),
                actionText,
                tone,
                i.Message,
                string.Join("\n", i.SampleFiles.Take(4))));
        }

        HasIncidents = Incidents.Count > 0;
    }
}
