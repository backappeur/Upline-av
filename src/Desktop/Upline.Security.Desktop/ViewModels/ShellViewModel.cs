using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

/// <summary>Fenêtre principale : navigation, état de connexion au service, relais des notifications.</summary>
public sealed partial class ShellViewModel : ObservableObject
{
    private readonly AgentConnection _connection;
    private readonly UserPreferences _preferences;
    private readonly IFileDialogs _dialogs;
    private ScanViewModel? _scanPage;

    public ShellViewModel(AgentConnection connection, UserPreferences preferences, IFileDialogs? dialogs = null)
    {
        _connection = connection;
        _preferences = preferences;
        _dialogs = dialogs ?? new WindowsFileDialogs();
        NavItems = BuildNavigation();

        _connection.PropertyChanged += OnConnectionChanged;
        _connection.Connected += (_, _) => _ = CurrentPage?.RefreshAsync();
        _connection.NotificationReceived += (_, n) =>
        {
            CurrentPage?.OnNotification(n);

            // La page d'analyse est conservée : elle suit la progression même lorsqu'elle n'est pas affichée.
            if (_scanPage is not null && !ReferenceEquals(CurrentPage, _scanPage))
            {
                _scanPage.OnNotification(n);
            }
        };
        LocalizationManager.Instance.CultureChanged += (_, _) => OnCultureChanged();

        SelectedItem = NavItems[0];
        UpdateConnectionTexts();
    }

    public IReadOnlyList<NavItem> NavItems { get; private set; }

    public string ProductName => ProductInfo.ProductName;

    public string VersionText => $"v{ProductInfo.Version.ToString(3)} · {ProductInfo.Edition}";

    [ObservableProperty]
    public partial NavItem? SelectedItem { get; set; }

    [ObservableProperty]
    public partial PageViewModel? CurrentPage { get; set; }

    [ObservableProperty]
    public partial string ConnectionText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string ConnectionDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone ConnectionTone { get; set; } = Tone.Info;

    [ObservableProperty]
    public partial bool IsConnecting { get; set; } = true;

    /// <summary>Page d'analyse unique (suivi de l'analyse en cours entre les navigations).</summary>
    public ScanViewModel ScanPage => _scanPage ??= new ScanViewModel(_connection, Navigate, _dialogs);

    public async Task StartQuickScanAsync()
    {
        Navigate("scan");
        await ScanPage.StartAsync(Contracts.Scanning.ScanType.Quick);
    }

    public void Navigate(string key)
    {
        var item = NavItems.FirstOrDefault(n => n.Key == key);
        if (item is not null)
        {
            SelectedItem = item;
        }
    }

    partial void OnSelectedItemChanged(NavItem? value)
    {
        if (value is null)
        {
            return;
        }

        var page = value.Factory();
        CurrentPage = page;
        _ = page.RefreshAsync();
    }

    private void OnConnectionChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(AgentConnection.State))
        {
            UpdateConnectionTexts();
            if (_connection.State == ConnectionState.Disconnected && CurrentPage is { RequiresAgent: true } page)
            {
                page.ErrorMessage = LocalizationManager.Instance["Error_NotConnected"];
            }
        }
    }

    private void UpdateConnectionTexts()
    {
        var l = LocalizationManager.Instance;
        IsConnecting = _connection.State == ConnectionState.Connecting;
        ConnectionText = l["Connection_" + _connection.State];
        ConnectionDetail = _connection.State switch
        {
            ConnectionState.Connected => l["Connection_ConnectedDetail"],
            ConnectionState.Connecting => l["Connection_ConnectingDetail"],
            _ => l["Connection_DisconnectedDetail"],
        };
        ConnectionTone = _connection.State switch
        {
            ConnectionState.Connected => Tone.Success,
            ConnectionState.Connecting => Tone.Info,
            _ => Tone.Danger,
        };
    }

    private void OnCultureChanged()
    {
        var key = SelectedItem?.Key;
        _scanPage = null;
        NavItems = BuildNavigation();
        OnPropertyChanged(nameof(NavItems));
        UpdateConnectionTexts();
        SelectedItem = NavItems.First(n => n.Key == key);
    }

    private List<NavItem> BuildNavigation()
    {
        var l = LocalizationManager.Instance;
        FeatureItem F(string glyph, string key) => new(glyph, l[key], l[key + "_Desc"]);

        return
        [
            new("dashboard", "Nav_Dashboard", "", null, () => new DashboardViewModel(_connection, Navigate, StartQuickScanAsync)),
            new("protection", "Nav_Protection", "", null, () => new ProtectionViewModel(_connection)),
            new("scan", "Nav_Scan", "", null, () => _scanPage ??= new ScanViewModel(_connection, Navigate, _dialogs)),
            new("schedule", "Nav_Schedule", "", null, () => new ScheduleViewModel(_connection)),
            new("exclusions", "Nav_Exclusions", "", null, () => new ExclusionsViewModel(_connection, _dialogs)),
            new("threats", "Nav_Threats", "", null, () => new ThreatCenterViewModel(_connection)),
            new("quarantine", "Nav_Quarantine", "", null, () => new QuarantineViewModel(_connection)),
            new("ransomware", "Nav_Ransomware", "", "V4.0", () => new PlannedFeatureViewModel(_connection, "Nav_Ransomware", "Ransomware_Description", "V4.0",
            [
                F("", "Ransomware_Behavior"), F("", "Ransomware_MassChanges"), F("", "Ransomware_Alerts"), F("", "Ransomware_Policies"),
            ])),
            new("history", "Nav_History", "", null, () => new ActivityHistoryViewModel(_connection)),
            new("reports", "Nav_Reports", "", null, () => new ReportsViewModel(_connection, _dialogs)),
            new("updates", "Nav_Updates", "", null, () => new UpdatesViewModel(_connection, _dialogs)),
            new("license", "Nav_License", "", "V7.0", () => new PlannedFeatureViewModel(_connection, "Nav_License", "License_Description", "V7.0",
            [
                F("", "License_Activation"), F("", "License_Subscription"), F("", "License_Editions"),
            ])),
            new("settings", "Nav_Settings", "", null, () => new SettingsViewModel(_connection, _preferences)),
            new("about", "Nav_About", "", null, () => new AboutViewModel(_connection)),
        ];
    }
}
