using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Updates;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

public sealed record UpdateOfferRow(Guid Id, string Glyph, string Title, string VersionText, string Details, bool IsSupported, string? Note);

public sealed record PipelineStepRow(string Glyph, Tone Tone, string Title, string Details, double Delay);

public sealed record UpdateHistoryRow(string Time, string Title, string VersionText, string StatusText, Tone StatusTone, string Message);

/// <summary>
/// Mises à jour : versions installées, recherche (updates.check), installation vérifiée
/// (updates.apply) avec le détail de chaque étape du pipeline, historique et source (updates.configure).
/// </summary>
public sealed partial class UpdatesViewModel(AgentConnection connection, IFileDialogs dialogs) : PageViewModel(connection)
{
    public static readonly int[] IntervalChoices = [1, 3, 6, 12, 24, 48, 168];

    public ObservableCollection<UpdateOfferRow> Offers { get; } = [];

    public ObservableCollection<PipelineStepRow> Pipeline { get; } = [];

    public ObservableCollection<UpdateHistoryRow> History { get; } = [];

    public IReadOnlyList<ChoiceOption<int>> Intervals { get; } =
        IntervalChoices.Select(h => new ChoiceOption<int>(h, h % 24 == 0 && h >= 24 ? LocalizationManager.Instance.Format("Updates_EveryDays", h / 24) : LocalizationManager.Instance.Format("Updates_EveryHours", h))).ToList();

    [ObservableProperty]
    public partial string SignaturesVersion { get; set; } = "—";

    [ObservableProperty]
    public partial string YaraVersion { get; set; } = "—";

    [ObservableProperty]
    public partial string AgentVersion { get; set; } = "—";

    [ObservableProperty]
    public partial string SignaturesDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string YaraDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string LastCheckText { get; set; } = "—";

    [ObservableProperty]
    public partial string LastSuccessText { get; set; } = "—";

    [ObservableProperty]
    public partial string NextCheckText { get; set; } = "—";

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsWorking { get; set; }

    public bool IsIdle => !IsWorking;

    [ObservableProperty]
    public partial string? WorkingText { get; set; }

    [ObservableProperty]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial Tone StatusTone { get; set; } = Tone.Info;

    [ObservableProperty]
    public partial bool HasOffers { get; set; }

    [ObservableProperty]
    public partial bool HasSource { get; set; }

    [ObservableProperty]
    public partial bool HasPipeline { get; set; }

    [ObservableProperty]
    public partial string? PipelineTitle { get; set; }

    [ObservableProperty]
    public partial Tone PipelineTone { get; set; } = Tone.Success;

    [ObservableProperty]
    public partial string Source { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool Automatic { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<int>? SelectedInterval { get; set; }

    [ObservableProperty]
    public partial string? SettingsMessage { get; set; }

    [ObservableProperty]
    public partial Tone SettingsTone { get; set; } = Tone.Success;

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType is NotificationTypes.UpdateCompleted or NotificationTypes.UpdateAvailable && !IsWorking)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        if (health.DetectionContent is { } content)
        {
            SignaturesDetail = L.Format("Updates_SignatureCount", content.SignatureCount);
            YaraDetail = content.YaraRulesVersion is null ? L["Updates_YaraUnavailable"] : L.Format("Updates_RuleCount", content.YaraRuleCount);
        }

        Apply(await Connection.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet, null, cancellationToken));
    }

    [RelayCommand]
    public async Task CheckAsync()
    {
        await RunAsync(L["Updates_Checking"], async () =>
        {
            var result = await Connection.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck);
            StatusTone = !result.Succeeded ? Tone.Danger : result.Available.Any(a => a.IsSupported) ? Tone.Info : Tone.Success;
            StatusMessage = result.Message;
        });
    }

    [RelayCommand]
    public async Task InstallAsync(UpdateOfferRow? offer)
    {
        if (offer is null || !offer.IsSupported)
        {
            return;
        }

        await RunAsync(L.Format("Updates_Installing", offer.Title, offer.VersionText), async () =>
        {
            Pipeline.Clear();
            HasPipeline = false;
            var result = await Connection.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(offer.Id));
            ShowPipeline(offer.Title, result);
        });
    }

    [RelayCommand]
    private async Task InstallAllAsync()
    {
        foreach (var offer in Offers.Where(o => o.IsSupported).ToList())
        {
            await InstallAsync(offer);
            if (StatusTone == Tone.Danger)
            {
                break;
            }
        }
    }

    [RelayCommand]
    private void Browse()
    {
        var folders = dialogs.PickFolders(L["Updates_PickSourceTitle"]);
        if (folders.Count > 0)
        {
            Source = folders[0];
        }
    }

    [RelayCommand]
    public async Task SaveSettingsAsync()
    {
        var settings = new UpdateSettingsDto(Source.Trim(), Automatic, SelectedInterval?.Value ?? 6);
        var errors = settings.Validate();
        if (errors.Count > 0)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = string.Join(" ", errors);
            return;
        }

        try
        {
            await Connection.SendAsync<UpdateSettingsDto>(Operations.UpdatesConfigure, settings);
            SettingsTone = Tone.Success;
            SettingsMessage = L["Updates_SettingsSaved"];
            Apply(await Connection.SendAsync<UpdateOverviewDto>(Operations.UpdatesGet));
        }
        catch (AgentRequestException ex)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["Updates_AdminRequired"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            SettingsTone = Tone.Danger;
            SettingsMessage = L["Error_NotConnected"];
        }
    }

    private async Task RunAsync(string workingText, Func<Task> action)
    {
        IsWorking = true;
        WorkingText = workingText;
        StatusMessage = null;
        try
        {
            await action();
        }
        catch (AgentRequestException ex)
        {
            StatusTone = Tone.Danger;
            StatusMessage = ex.ErrorCode switch
            {
                ErrorCodes.AccessDenied => L["Updates_AdminRequired"],
                ErrorCodes.Busy => L["Updates_Busy"],
                _ => ex.Message,
            };
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            StatusTone = Tone.Danger;
            StatusMessage = L["Error_NotConnected"];
        }
        finally
        {
            IsWorking = false;
            WorkingText = null;
        }

        try
        {
            // Rechargement complet : versions, nombre de signatures et de règles actives, offres, historique.
            await LoadAsync(CancellationToken.None);
        }
        catch (Exception ex) when (ex is AgentRequestException or IOException or TimeoutException)
        {
        }
    }

    private void ShowPipeline(string title, UpdateResult result)
    {
        Pipeline.Clear();
        var delay = 0d;
        foreach (var step in result.Steps ?? [])
        {
            var (glyph, tone) = step.Step == UpdatePipelineStep.Rollback
                ? ("", step.Succeeded ? Tone.Warning : Tone.Danger)
                : step.Succeeded ? ("", Tone.Success) : ("", Tone.Danger);
            Pipeline.Add(new PipelineStepRow(glyph, tone, L["UpdateStep_" + step.Step], step.Details, delay));
            delay += 70;
        }

        HasPipeline = Pipeline.Count > 0;
        (PipelineTone, PipelineTitle) = result.Status switch
        {
            UpdateStatus.Completed => (Tone.Success, L.Format("Updates_PipelineCompleted", title)),
            UpdateStatus.RolledBack => (Tone.Warning, L.Format("Updates_PipelineRolledBack", title)),
            _ => (Tone.Danger, L.Format("Updates_PipelineFailed", title)),
        };
        StatusTone = PipelineTone == Tone.Success ? Tone.Success : Tone.Danger;
        StatusMessage = result.Message;
    }

    private void Apply(UpdateOverviewDto overview)
    {
        var culture = L.Culture;
        AgentVersion = overview.State.AgentVersion;
        SignaturesVersion = overview.State.SignaturesVersion ?? "—";
        YaraVersion = overview.State.YaraRulesVersion ?? "—";
        LastCheckText = overview.State.LastCheckAt?.ToLocalTime().ToString("g", culture) ?? L["Common_Never"];
        LastSuccessText = overview.State.LastSuccessfulUpdateAt?.ToLocalTime().ToString("g", culture) ?? L["Common_Never"];
        NextCheckText = overview.NextAutomaticCheckAt?.ToLocalTime().ToString("g", culture) ?? L["Updates_AutomaticOff"];

        if (!IsWorking)
        {
            Source = overview.Settings.Source;
            Automatic = overview.Settings.Automatic;
            SelectedInterval = Intervals.FirstOrDefault(i => i.Value == overview.Settings.CheckIntervalHours) ?? Intervals[2];
        }

        HasSource = overview.Settings.Source.Length > 0;
        Offers.Clear();
        foreach (var u in overview.Available)
        {
            var details = L.Format("Updates_OfferDetails", u.CurrentVersion ?? "—", u.PublishedAt.ToLocalTime().ToString("d", culture), FormatSize(u.SizeBytes));
            Offers.Add(new UpdateOfferRow(u.Id, Glyph(u.Type), L["UpdateType_" + u.Type], u.Version, details, u.IsSupported, u.Notes));
        }

        HasOffers = Offers.Count > 0;
        History.Clear();
        foreach (var h in overview.History)
        {
            var (text, tone) = h.Status switch
            {
                UpdateStatus.Completed => (L["UpdateStatus_Completed"], Tone.Success),
                UpdateStatus.RolledBack => (L["UpdateStatus_RolledBack"], Tone.Warning),
                UpdateStatus.Failed => (L["UpdateStatus_Failed"], Tone.Danger),
                _ => (L["UpdateStatus_InProgress"], Tone.Info),
            };
            History.Add(new UpdateHistoryRow(
                h.StartedAt.ToLocalTime().ToString("g", culture),
                L["UpdateType_" + h.Type],
                $"{h.FromVersion ?? "—"} → {h.ToVersion}",
                text,
                tone,
                h.Message ?? string.Empty));
        }
    }

    private static string Glyph(UpdateType type) => type switch
    {
        UpdateType.Signatures => "",
        UpdateType.YaraRules => "",
        UpdateType.Engine => "",
        _ => "",
    };

    private static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} o",
        < 1024 * 1024 => $"{bytes / 1024d:0.#} Kio",
        _ => $"{bytes / (1024d * 1024):0.#} Mio",
    };
}
