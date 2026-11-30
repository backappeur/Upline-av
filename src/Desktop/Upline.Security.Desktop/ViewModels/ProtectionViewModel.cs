using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Detection.Contracts;
using Upline.Security.Desktop.Infrastructure;

namespace Upline.Security.Desktop.ViewModels;

public sealed record ProtectionComponentItem(string Glyph, string Name, string Description, string StatusText, Tone Tone, string Detail, string? PlannedRelease);

/// <summary>Dossier surveillé : état réel de sa surveillance, retrait possible s'il a été ajouté par un administrateur.</summary>
public sealed record WatchedFolderItem(string Path, string KindText, bool IsCustom, string StatusText, Tone Tone, string? Error, IRelayCommand RemoveCommand);

/// <summary>Détection en temps réel affichée dans la page Protection.</summary>
public sealed record RealtimeDetectionItem(string Time, string ThreatName, string Path, string VerdictText, Tone VerdictTone, string OriginText, string ActionText, Tone ActionTone);

/// <summary>
/// Protection : état réel de la protection en temps réel (realtime.get) et des autres composants
/// (protection.get). L'activation et les options sont réservées aux administrateurs et appliquées
/// par le service ; l'interface n'affiche jamais un état qu'il n'a pas confirmé.
/// </summary>
public sealed partial class ProtectionViewModel(AgentConnection connection, IFileDialogs? dialogs = null) : PageViewModel(connection)
{
    private readonly IFileDialogs _dialogs = dialogs ?? new WindowsFileDialogs();
    private readonly List<string> _extraPaths = [];
    private RealtimeSettingsDto? _applied;
    private bool _loading;

    public ObservableCollection<ProtectionComponentItem> Components { get; } = [];

    public ObservableCollection<WatchedFolderItem> WatchedFolders { get; } = [];

    public ObservableCollection<RealtimeDetectionItem> RecentDetections { get; } = [];

    [ObservableProperty]
    public partial string LevelText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone LevelTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial bool IsRealtimeAvailable { get; set; }

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial string RealtimeTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string RealtimeDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string RealtimeStatusText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone RealtimeTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial bool IsRealtimeOn { get; set; }

    [ObservableProperty]
    public partial string ExecutionText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone ExecutionTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial string ActiveSinceText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string FilesAnalyzedText { get; set; } = "0";

    [ObservableProperty]
    public partial string ThreatsBlockedText { get; set; } = "0";

    [ObservableProperty]
    public partial string ThreatsBlockedDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string SuspiciousText { get; set; } = "0";

    [ObservableProperty]
    public partial string NotAnalyzedText { get; set; } = "0";

    [ObservableProperty]
    public partial string NotAnalyzedDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string LastAnalysisText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial int DetectionsCount { get; set; }

    [ObservableProperty]
    public partial bool Enabled { get; set; }

    [ObservableProperty]
    public partial bool AutoQuarantine { get; set; }

    [ObservableProperty]
    public partial bool TerminateProcesses { get; set; }

    [ObservableProperty]
    public partial bool ScanAllFiles { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AddFolderCommand))]
    public partial string NewFolder { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool HasChanges { get; set; }

    [ObservableProperty]
    public partial string? SettingsMessage { get; set; }

    [ObservableProperty]
    public partial Tone SettingsTone { get; set; } = Tone.Success;

    [ObservableProperty]
    public partial bool IsSaving { get; set; }

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType is NotificationTypes.ProtectionStateChanged or NotificationTypes.EngineHealthChanged
            or NotificationTypes.ThreatDetected or NotificationTypes.QuarantineRestored)
        {
            _ = RefreshAsync();
        }
    }

    /// <summary>Applique les réglages au service (administrateur).</summary>
    [RelayCommand]
    public async Task SaveSettingsAsync()
    {
        var settings = new RealtimeSettingsDto(Enabled, AutoQuarantine, TerminateProcesses, ScanAllFiles, _extraPaths.ToList());
        var errors = settings.Validate();
        if (errors.Count > 0)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = string.Join(" ", errors);
            return;
        }

        IsSaving = true;
        try
        {
            var status = await Connection.SendAsync<RealtimeStatusDto>(Operations.RealtimeConfigure, settings);
            ApplyRealtime(status);
            SettingsTone = Tone.Success;
            SettingsMessage = status.State == RealtimeState.Disabled ? L["Realtime_SavedDisabled"] : L["Realtime_Saved"];
            await LoadComponentsAsync(CancellationToken.None);
        }
        catch (AgentRequestException ex)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Realtime_AdminRequired"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = L["Error_NotConnected"];
        }
        finally
        {
            IsSaving = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanAddFolder))]
    private void AddFolder()
    {
        var path = NewFolder.Trim();
        var errors = new RealtimeSettingsDto(ExtraPaths: [path]).Validate();
        if (errors.Count > 0)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = string.Join(" ", errors);
            return;
        }

        if (!_extraPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
        {
            _extraPaths.Add(path);
        }

        NewFolder = string.Empty;
        SettingsMessage = null;
        RebuildPendingFolders();
        UpdateHasChanges();
    }

    private bool CanAddFolder() => !string.IsNullOrWhiteSpace(NewFolder);

    [RelayCommand]
    private void Browse()
    {
        var folders = _dialogs.PickFolders(L["Realtime_BrowseTitle"]);
        if (folders.Count > 0)
        {
            NewFolder = folders[0];
        }
    }

    /// <summary>Le grand interrupteur s'applique immédiatement (avec les autres réglages en attente).</summary>
    partial void OnEnabledChanged(bool value)
    {
        UpdateHasChanges();
        if (!_loading && _applied is not null && IsAdministrator && value != _applied.Enabled)
        {
            _ = SaveSettingsAsync();
        }
    }

    partial void OnAutoQuarantineChanged(bool value) => UpdateHasChanges();

    partial void OnTerminateProcessesChanged(bool value) => UpdateHasChanges();

    partial void OnScanAllFilesChanged(bool value) => UpdateHasChanges();

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        await LoadComponentsAsync(cancellationToken);

        try
        {
            ApplyRealtime(await Connection.SendAsync<RealtimeStatusDto>(Operations.RealtimeGet, null, cancellationToken));
            IsRealtimeAvailable = true;
        }
        catch (AgentRequestException ex) when (ex.ErrorCode == ErrorCodes.FeatureNotAvailable)
        {
            // Service d'une version antérieure : la page n'affiche que les composants.
            IsRealtimeAvailable = false;
        }
    }

    private async Task LoadComponentsAsync(CancellationToken cancellationToken)
    {
        var state = await Connection.SendAsync<ProtectionState>(Operations.ProtectionGet, null, cancellationToken);
        LevelText = L["ProtectionLevel_" + state.Level];
        LevelTone = state.Level switch
        {
            ProtectionLevel.Active => Tone.Success,
            ProtectionLevel.Partial => Tone.Info,
            _ => Tone.Neutral,
        };

        Components.Clear();
        foreach (var c in state.Components.Where(c => c.Component != ProtectionComponent.RealtimeFileMonitoring))
        {
            var glyph = c.Component switch
            {
                ProtectionComponent.RansomwareShield => "",
                ProtectionComponent.Amsi => "",
                _ => "",
            };
            var statusText = c.IsEnabled ? L["Protection_StatusOn"] : L["Protection_StatusOff"];
            var detail = c.PlannedRelease is not null && !c.IsEnabled ? L.Format("Module_PlannedFor", c.PlannedRelease) : c.Message;
            Components.Add(new ProtectionComponentItem(glyph, L["Component_" + c.Component], L["ComponentDesc_" + c.Component], statusText, c.IsEnabled ? Tone.Success : Tone.Neutral, detail, c.PlannedRelease));
        }
    }

    private void ApplyRealtime(RealtimeStatusDto s)
    {
        var culture = L.Culture;
        RealtimeTone = s.State switch
        {
            RealtimeState.Active => Tone.Success,
            RealtimeState.Degraded or RealtimeState.Disabled => Tone.Warning,
            RealtimeState.Faulted => Tone.Danger,
            _ => Tone.Info,
        };
        IsRealtimeOn = s.State is RealtimeState.Active or RealtimeState.Degraded;
        RealtimeStatusText = L["RealtimeState_" + s.State];
        RealtimeTitle = L["RealtimeTitle_" + s.State];
        RealtimeDetail = s.State switch
        {
            RealtimeState.Active => L["Realtime_ActiveDesc"],
            RealtimeState.Disabled => L["Realtime_DisabledDesc"],
            _ => s.Message,
        };
        ExecutionText = s.ExecutionMonitoringActive ? L["Realtime_ExecutionOn"] : L.Format("Realtime_ExecutionOff", s.ExecutionMonitoringMessage);
        ExecutionTone = s.ExecutionMonitoringActive ? Tone.Success : Tone.Neutral;
        ActiveSinceText = s.ActiveSince is { } since ? L.Format("Realtime_ActiveSince", since.ToLocalTime().ToString("g", culture)) : string.Empty;
        FilesAnalyzedText = s.FilesAnalyzed.ToString("N0", culture);
        ThreatsBlockedText = s.ThreatsBlocked.ToString(culture);
        ThreatsBlockedDetail = L.Format("Realtime_TotalBlocked", s.TotalThreatsBlocked);
        SuspiciousText = s.SuspiciousFound.ToString(culture);
        NotAnalyzedText = (s.NotAnalyzed + s.EventsDropped).ToString("N0", culture);
        NotAnalyzedDetail = s.EventsDropped > 0 ? L.Format("Realtime_EventsDropped", s.EventsDropped) : L["Realtime_NotAnalyzedDetail"];
        LastAnalysisText = s.LastAnalysisAt is { } last ? L.Format("Realtime_LastAnalysis", last.ToLocalTime().ToString("T", culture)) : L["Realtime_NoAnalysisYet"];

        WatchedFolders.Clear();
        foreach (var folder in s.WatchedPaths)
        {
            var (text, tone) = !IsRealtimeOn ? (L["Realtime_FolderIdle"], Tone.Neutral)
                : folder.IsActive ? (L["Realtime_FolderActive"], Tone.Success)
                : (L["Realtime_FolderError"], Tone.Danger);
            var path = folder.Path;
            WatchedFolders.Add(new WatchedFolderItem(path, folder.IsDefault ? L["Realtime_FolderDefault"] : L["Realtime_FolderCustom"], !folder.IsDefault, text, tone, folder.Error,
                new RelayCommand(() => RemoveFolder(path))));
        }

        RecentDetections.Clear();
        foreach (var d in s.RecentDetections)
        {
            var origin = d.Trigger is { } trigger
                ? (trigger == RealtimeTrigger.Executed && d.ProcessName is not null ? L.Format("RealtimeTrigger_ExecutedBy", d.ProcessName) : L["RealtimeTrigger_" + trigger])
                : L["ThreatSource_Realtime"];
            RecentDetections.Add(new RealtimeDetectionItem(
                d.DetectedAt.ToLocalTime().ToString("g", culture),
                d.ThreatName,
                d.FilePath,
                Verdicts.Text(d.Status),
                Verdicts.ToneOf(d.Status),
                origin,
                Verdicts.Action(d.ActionTaken),
                d.ActionTaken == "Quarantined" ? Tone.Success : d.Status == DetectionStatus.Detected ? Tone.Warning : Tone.Neutral));
        }

        DetectionsCount = RecentDetections.Count;

        _loading = true;
        _applied = s.Settings;
        Enabled = s.Settings.Enabled;
        AutoQuarantine = s.Settings.AutoQuarantine;
        TerminateProcesses = s.Settings.TerminateProcesses;
        ScanAllFiles = s.Settings.ScanAllFiles;
        _extraPaths.Clear();
        _extraPaths.AddRange(s.Settings.ExtraPaths ?? []);
        _loading = false;
        HasChanges = false;
    }

    private void RemoveFolder(string path)
    {
        if (!IsAdministrator)
        {
            return;
        }

        _extraPaths.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
        RebuildPendingFolders();
        UpdateHasChanges();
    }

    /// <summary>Affiche les dossiers ajoutés ou retirés, en attente d'enregistrement (aucun n'est présenté comme surveillé).</summary>
    private void RebuildPendingFolders()
    {
        foreach (var item in WatchedFolders.Where(f => f.IsCustom && !_extraPaths.Contains(f.Path, StringComparer.OrdinalIgnoreCase)).ToList())
        {
            WatchedFolders.Remove(item);
        }

        foreach (var path in _extraPaths.Where(p => !WatchedFolders.Any(f => string.Equals(f.Path, p, StringComparison.OrdinalIgnoreCase))))
        {
            var captured = path;
            WatchedFolders.Add(new WatchedFolderItem(path, L["Realtime_FolderCustom"], true, L["Realtime_FolderPending"], Tone.Info, null, new RelayCommand(() => RemoveFolder(captured))));
        }
    }

    private void UpdateHasChanges()
    {
        if (_loading || _applied is null)
        {
            return;
        }

        HasChanges = Enabled != _applied.Enabled
            || AutoQuarantine != _applied.AutoQuarantine
            || TerminateProcesses != _applied.TerminateProcesses
            || ScanAllFiles != _applied.ScanAllFiles
            || !_extraPaths.SequenceEqual(_applied.ExtraPaths ?? [], StringComparer.OrdinalIgnoreCase);
        if (HasChanges)
        {
            SettingsMessage = null;
        }
    }
}
