using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

public sealed record ProtectionComponentItem(string Glyph, string Name, string Description, string StatusText, Tone Tone, string Detail, string? PlannedRelease);

/// <summary>Protection : état réel de chaque composant (protection.get).</summary>
public sealed partial class ProtectionViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<ProtectionComponentItem> Components { get; } = [];

    [ObservableProperty]
    public partial string LevelText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial Tone LevelTone { get; set; } = Tone.Neutral;

    public override void OnNotification(LocalNotification notification)
    {
        if (notification.EventType is NotificationTypes.ProtectionStateChanged or NotificationTypes.EngineHealthChanged)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var state = await Connection.SendAsync<ProtectionState>(Operations.ProtectionGet, null, cancellationToken);
        LevelText = L["ProtectionLevel_" + state.Level];
        LevelTone = state.Level switch
        {
            Contracts.Protection.ProtectionLevel.Active => Tone.Success,
            Contracts.Protection.ProtectionLevel.Partial => Tone.Warning,
            _ => Tone.Neutral,
        };

        Components.Clear();
        foreach (var c in state.Components)
        {
            var glyph = c.Component switch
            {
                Contracts.Protection.ProtectionComponent.RealtimeFileMonitoring => "",
                Contracts.Protection.ProtectionComponent.RansomwareShield => "",
                Contracts.Protection.ProtectionComponent.Amsi => "",
                _ => "",
            };
            var statusText = c.IsEnabled ? L["Protection_StatusOn"] : L["Protection_StatusOff"];
            var detail = c.PlannedRelease is not null && !c.IsEnabled ? L.Format("Module_PlannedFor", c.PlannedRelease) : c.Message;
            Components.Add(new ProtectionComponentItem(
                glyph,
                L["Component_" + c.Component],
                L["ComponentDesc_" + c.Component],
                statusText,
                c.IsEnabled ? Tone.Success : Tone.Neutral,
                detail,
                c.PlannedRelease));
        }
    }
}

public sealed record ThreatItem(string Time, string Name, string Category, string Severity, string Path, string Confidence);

/// <summary>Centre des menaces : historique réel enregistré par le service (threats.list).</summary>
public sealed partial class ThreatCenterViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<ThreatItem> Threats { get; } = [];

    [ObservableProperty]
    public partial int TotalCount { get; set; }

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
                t.Category.ToString(),
                t.Severity.ToString(),
                t.FilePath,
                t.ConfidenceScore.ToString("P0", L.Culture)));
        }
    }
}

public sealed record QuarantineDisplayItem(string Time, string ThreatName, string OriginalPath, string Sha256Short, string StatusText);

/// <summary>Quarantaine : métadonnées réelles (quarantine.list). L'interface ne touche jamais aux fichiers isolés.</summary>
public sealed partial class QuarantineViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<QuarantineDisplayItem> Items { get; } = [];

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var items = await Connection.SendAsync<List<QuarantineItem>>(Operations.QuarantineList, null, cancellationToken);
        TotalCount = items.Count;
        Items.Clear();
        foreach (var i in items)
        {
            Items.Add(new QuarantineDisplayItem(i.CreatedAt.ToLocalTime().ToString("g", L.Culture), i.ThreatName, i.OriginalPath, i.Sha256[..12] + "…", L["QuarantineStatus_" + i.Status]));
        }
    }
}

/// <summary>Historique d'activité : logs.query avec recherche, filtre et pagination côté service.</summary>
public sealed partial class ActivityHistoryViewModel : PageViewModel
{
    private const int PageSize = 25;

    public ActivityHistoryViewModel(AgentConnection connection)
        : base(connection)
    {
        Categories = [new LogCategoryOption(null, L["History_AllCategories"]), .. Enum.GetValues<LogCategory>().Select(c => new LogCategoryOption(c, L["LogCategory_" + c]))];
        SelectedCategory = Categories[0];
    }

    public ObservableCollection<ActivityItem> Entries { get; } = [];

    public IReadOnlyList<LogCategoryOption> Categories { get; }

    [ObservableProperty]
    public partial LogCategoryOption SelectedCategory { get; set; }

    [ObservableProperty]
    public partial string SearchText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(PreviousPageCommand), nameof(NextPageCommand))]
    public partial int Page { get; set; } = 1;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(PreviousPageCommand), nameof(NextPageCommand))]
    public partial int TotalPages { get; set; } = 1;

    [ObservableProperty]
    public partial string PageText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    partial void OnSelectedCategoryChanged(LogCategoryOption value)
    {
        if (HasLoaded)
        {
            Page = 1;
            _ = RefreshAsync();
        }
    }

    [RelayCommand]
    private Task SearchAsync()
    {
        Page = 1;
        return RefreshAsync();
    }

    [RelayCommand(CanExecute = nameof(CanGoPrevious))]
    private Task PreviousPageAsync()
    {
        Page--;
        return RefreshAsync();
    }

    [RelayCommand(CanExecute = nameof(CanGoNext))]
    private Task NextPageAsync()
    {
        Page++;
        return RefreshAsync();
    }

    private bool CanGoPrevious() => Page > 1;

    private bool CanGoNext() => Page < TotalPages;

    public override void OnNotification(LocalNotification notification)
    {
        if (Page == 1 && string.IsNullOrEmpty(SearchText))
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var search = string.IsNullOrWhiteSpace(SearchText) ? null : SearchText.Trim();
        var request = new LogsQueryRequest(Category: SelectedCategory.Value, Search: search, Page: Page, PageSize: PageSize);
        var result = await Connection.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, request, cancellationToken);
        TotalCount = result.TotalCount;
        TotalPages = Math.Max(1, (int)Math.Ceiling(result.TotalCount / (double)PageSize));
        PageText = L.Format("History_PageOf", Page, TotalPages, result.TotalCount);
        Entries.Clear();
        foreach (var entry in result.Items)
        {
            Entries.Add(ActivityItem.From(entry));
        }
    }
}

public sealed record LanguageOption(string Code, string Label);

/// <summary>Paramètres de l'interface (langue) et informations de connexion réelles.</summary>
public sealed partial class SettingsViewModel : PageViewModel
{
    private readonly UserPreferences _preferences;

    public SettingsViewModel(AgentConnection connection, UserPreferences preferences)
        : base(connection)
    {
        _preferences = preferences;
        SelectedLanguage = Languages.First(l => l.Code == preferences.Language);
    }

    public IReadOnlyList<LanguageOption> Languages { get; } = [new("fr", "Français"), new("en", "English")];

    public ObservableCollection<InfoLine> ConnectionInfo { get; } = [];

    [ObservableProperty]
    public partial LanguageOption SelectedLanguage { get; set; }

    public override bool RequiresAgent => false;

    partial void OnSelectedLanguageChanged(LanguageOption value)
    {
        if (value.Code == _preferences.Language)
        {
            return;
        }

        _preferences.Language = value.Code;
        _preferences.Save();
        LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo(value.Code));
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        ConnectionInfo.Clear();
        ConnectionInfo.Add(new InfoLine(L["Settings_Pipe"], Connection.PipeName));
        ConnectionInfo.Add(new InfoLine(L["Settings_ConnectionState"], L["Connection_" + Connection.State]));
        if (Connection.State == ConnectionState.Connected)
        {
            var report = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
            ConnectionInfo.Add(new InfoLine(L["Settings_User"], report.Client.UserName));
            ConnectionInfo.Add(new InfoLine(L["Settings_Privileges"], report.Client.IsAdministrator ? L["Settings_PrivilegesAdmin"] : L["Settings_PrivilegesStandard"]));
            ConnectionInfo.Add(new InfoLine(L["Settings_Protocol"], report.ProtocolVersion.ToString(CultureInfo.InvariantCulture)));
        }
    }
}

/// <summary>À propos : identité produit et version réelle de l'agent.</summary>
public sealed partial class AboutViewModel(AgentConnection connection) : PageViewModel(connection)
{
    public ObservableCollection<InfoLine> Details { get; } = [];

    public override bool RequiresAgent => false;

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        Details.Clear();
        Details.Add(new InfoLine(L["About_Product"], ProductInfo.ProductName));
        Details.Add(new InfoLine(L["About_PublisherLabel"], ProductInfo.Publisher));
        Details.Add(new InfoLine(L["About_Edition"], ProductInfo.Edition));
        Details.Add(new InfoLine(L["About_Release"], ProductInfo.ReleaseName));
        Details.Add(new InfoLine(L["About_DesktopVersion"], typeof(AboutViewModel).Assembly.GetName().Version?.ToString(3) ?? "—"));
        string agent;
        if (Connection.State == ConnectionState.Connected)
        {
            var report = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
            agent = report.AgentVersion;
        }
        else
        {
            agent = L["Connection_Disconnected"];
        }

        Details.Add(new InfoLine(L["About_AgentVersion"], agent));
        Details.Add(new InfoLine(L["About_Platforms"], "Windows 10, Windows 11, Windows Server 2016–2025 (x64)"));
    }
}

/// <summary>Fonctionnalité prévue : page explicite, sans bouton actif ni donnée simulée.</summary>
public sealed partial class PlannedFeatureViewModel(
    AgentConnection connection,
    string titleKey,
    string descriptionKey,
    string plannedRelease,
    IReadOnlyList<FeatureItem> features) : PageViewModel(connection)
{
    public string Title => L[titleKey];

    public string Description => L[descriptionKey];

    public string PlannedRelease { get; } = plannedRelease;

    public string PlannedBadge => L.Format("Planned_Badge", PlannedRelease);

    public string PlannedNotice => L.Format("Planned_Notice", PlannedRelease);

    public IReadOnlyList<FeatureItem> Features { get; } = features;

    public override bool RequiresAgent => false;

    protected override Task LoadAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
