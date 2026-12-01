using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

public sealed record EditionColumn(string Name, string Tagline, bool IsCurrent);

public sealed record MatrixCell(bool Included, bool IsCurrent, string? PlannedRelease)
{
    public bool IsPlanned => Included && PlannedRelease is not null;

    public bool IsAvailable => Included && PlannedRelease is null;
}

public sealed record FeatureMatrixRow(string Name, string Description, string? PlannedText, IReadOnlyList<MatrixCell> Cells);

/// <summary>
/// Licence : état réel (license.get), activation d'une clé ou d'un fichier .lic (license.activate),
/// essai gratuit (license.trial), retrait (license.deactivate) et comparatif des éditions.
/// </summary>
public sealed partial class LicenseViewModel(AgentConnection connection, IFileDialogs dialogs, Action<string>? copyToClipboard = null) : PageViewModel(connection)
{
    public ObservableCollection<EditionColumn> Editions { get; } = [];

    public ObservableCollection<FeatureMatrixRow> Matrix { get; } = [];

    [ObservableProperty]
    public partial string EditionName { get; set; } = "—";

    [ObservableProperty]
    public partial string StateText { get; set; } = "—";

    [ObservableProperty]
    public partial Tone StateTone { get; set; } = Tone.Neutral;

    [ObservableProperty]
    public partial string Summary { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? ProblemText { get; set; }

    [ObservableProperty]
    public partial string CustomerText { get; set; } = "—";

    [ObservableProperty]
    public partial string LicenseIdText { get; set; } = "—";

    [ObservableProperty]
    public partial string SeatsText { get; set; } = "—";

    [ObservableProperty]
    public partial string ValidityText { get; set; } = "—";

    [ObservableProperty]
    public partial string? DaysText { get; set; }

    /// <summary>Part restante de la période (licence ou essai), de 0 à 1.</summary>
    [ObservableProperty]
    public partial double RemainingRatio { get; set; }

    [ObservableProperty]
    public partial bool HasPeriod { get; set; }

    [ObservableProperty]
    public partial string MachineId { get; set; } = "—";

    [ObservableProperty]
    public partial string MachineBindingText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool HasLicense { get; set; }

    [ObservableProperty]
    public partial bool TrialAvailable { get; set; }

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial string KeyInput { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsWorking { get; set; }

    public bool IsIdle => !IsWorking;

    [ObservableProperty]
    public partial bool IsConfirmingRemoval { get; set; }

    [ObservableProperty]
    public partial string? ActionMessage { get; set; }

    [ObservableProperty]
    public partial Tone ActionTone { get; set; } = Tone.Success;

    public LicenseStatusDto? Status { get; private set; }

    public override void OnNotification(LocalNotification notification)
    {
        if (notification?.EventType == NotificationTypes.LicenseChanged && !IsWorking)
        {
            _ = RefreshAsync();
        }
    }

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        Apply(await Connection.SendAsync<LicenseStatusDto>(Operations.LicenseGet, null, cancellationToken));
    }

    [RelayCommand]
    public async Task ActivateAsync()
    {
        if (string.IsNullOrWhiteSpace(KeyInput))
        {
            ActionTone = Tone.Danger;
            ActionMessage = L["License_KeyEmpty"];
            return;
        }

        var key = KeyInput;
        await RunAsync(Operations.LicenseActivate, new LicenseActivateRequest(key), clearKeyOnSuccess: true);
    }

    [RelayCommand]
    private async Task ImportFileAsync()
    {
        var path = dialogs.PickFile(L["License_ImportTitle"]);
        if (path is null)
        {
            return;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length > LicenseActivateRequest.MaxKeyLength)
            {
                ActionTone = Tone.Danger;
                ActionMessage = L["License_FileTooLarge"];
                return;
            }

            KeyInput = await File.ReadAllTextAsync(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActionTone = Tone.Danger;
            ActionMessage = L.Format("License_FileUnreadable", ex.Message);
            return;
        }

        await ActivateAsync();
    }

    [RelayCommand]
    public Task StartTrialAsync() => RunAsync(Operations.LicenseTrial, null, clearKeyOnSuccess: false);

    [RelayCommand]
    private void AskRemoval() => IsConfirmingRemoval = true;

    [RelayCommand]
    private void CancelRemoval() => IsConfirmingRemoval = false;

    [RelayCommand]
    private async Task ConfirmRemovalAsync()
    {
        IsConfirmingRemoval = false;
        await RunAsync(Operations.LicenseDeactivate, null, clearKeyOnSuccess: false);
    }

    [RelayCommand]
    private void CopyMachineId()
    {
        if (Status is null)
        {
            return;
        }

        (copyToClipboard ?? System.Windows.Clipboard.SetText)(Status.MachineId);
        ActionTone = Tone.Info;
        ActionMessage = L["License_MachineIdCopied"];
    }

    private async Task RunAsync(string operation, object? payload, bool clearKeyOnSuccess)
    {
        IsWorking = true;
        ActionMessage = null;
        try
        {
            var result = await Connection.SendAsync<LicenseActionResult>(operation, payload);
            ActionTone = result.Succeeded ? Tone.Success : Tone.Danger;
            ActionMessage = result.Succeeded ? SuccessText(operation, result.Status) : ProblemMessage(result.Problem, result.Message);
            if (result.Succeeded && clearKeyOnSuccess)
            {
                KeyInput = string.Empty;
            }

            Apply(result.Status);
        }
        catch (AgentRequestException ex)
        {
            ActionTone = Tone.Danger;
            ActionMessage = ex.ErrorCode == ErrorCodes.AccessDenied ? L["License_AdminRequired"] : ex.Message;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            ActionTone = Tone.Danger;
            ActionMessage = L["Error_NotConnected"];
        }
        finally
        {
            IsWorking = false;
        }
    }

    private static string SuccessText(string operation, LicenseStatusDto status) => operation switch
    {
        Operations.LicenseActivate => L.Format("License_Activated", EditionCatalog.NameOf(status.EffectiveEdition), status.Customer ?? "—", FormatDate(status.ExpiresAt)),
        Operations.LicenseTrial => L.Format("License_TrialStarted", EditionCatalog.NameOf(status.EffectiveEdition), FormatDate(status.TrialEndsAt)),
        _ => L["License_Removed"],
    };

    private static string ProblemMessage(LicenseProblem problem, string fallback) =>
        problem == LicenseProblem.None ? fallback : L["LicenseProblem_" + problem] + " " + L["License_CurrentKept"];

    private static string FormatDate(DateTime? value) => value?.ToLocalTime().ToString("d", L.Culture) ?? "—";

    public void Apply(LicenseStatusDto s)
    {
        ArgumentNullException.ThrowIfNull(s);
        Status = s;
        EditionName = EditionCatalog.NameOf(s.EffectiveEdition);
        StateText = L["LicenseState_" + s.State];
        StateTone = ToneOf(s.State);
        Summary = s.State switch
        {
            LicenseState.Active => L.Format("License_SummaryActive", EditionName, FormatDate(s.ExpiresAt)),
            LicenseState.ExpiringSoon => L.Format("License_SummaryExpiringSoon", EditionName, s.DaysRemaining ?? 0),
            LicenseState.GracePeriod => L.Format("License_SummaryGrace", FormatDate(s.ExpiresAt), s.DaysRemaining ?? 0),
            LicenseState.Trial => L.Format("License_SummaryTrial", EditionName, s.DaysRemaining ?? 0),
            LicenseState.TrialExpired => L["License_SummaryTrialExpired"],
            LicenseState.Expired => L.Format("License_SummaryExpired", FormatDate(s.ExpiresAt)),
            LicenseState.Invalid => L["License_SummaryInvalid"],
            _ => L["License_SummaryUnlicensed"],
        };
        ProblemText = s.Problem == LicenseProblem.None ? null : L["LicenseProblem_" + s.Problem];
        HasLicense = s.HasLicense;
        TrialAvailable = s.TrialAvailable;
        CustomerText = s.Customer ?? "—";
        LicenseIdText = s.LicenseId ?? "—";
        SeatsText = s.HasLicense ? L.Format("License_SeatsValue", s.Seats) : "—";
        MachineId = s.MachineId;
        MachineBindingText = s.IsMachineBound ? L["License_MachineBound"] : L["License_MachineNotBound"];

        (ValidityText, DaysText, RemainingRatio, HasPeriod) = s.State switch
        {
            LicenseState.Trial => (L.Format("License_TrialUntil", FormatDate(s.TrialEndsAt)), L.Format("License_DaysLeft", s.DaysRemaining ?? 0), Ratio(s.DaysRemaining, EditionCatalog.TrialDays), true),
            LicenseState.Active or LicenseState.ExpiringSoon when s.IssuedAt is not null && s.ExpiresAt is not null =>
                (L.Format("License_ValidUntil", FormatDate(s.ExpiresAt)), L.Format("License_DaysLeft", s.DaysRemaining ?? 0), Ratio(s.DaysRemaining, Math.Max(1, (s.ExpiresAt.Value - s.IssuedAt.Value).TotalDays)), true),
            LicenseState.GracePeriod => (L.Format("License_GraceUntil", FormatDate(s.GraceEndsAt)), L.Format("License_DaysLeft", s.DaysRemaining ?? 0), Ratio(s.DaysRemaining, EditionCatalog.GraceDays), true),
            _ when s.ExpiresAt is not null => (L.Format("License_ValidUntil", FormatDate(s.ExpiresAt)), null, 0d, false),
            _ => ("—", null, 0d, false),
        };

        BuildMatrix(s);
    }

    private static double Ratio(int? days, double total) => days is null ? 0 : Math.Clamp(days.Value / total, 0.02, 1);

    public static Tone ToneOf(LicenseState state) => state switch
    {
        LicenseState.Active => Tone.Success,
        LicenseState.Trial => Tone.Info,
        LicenseState.ExpiringSoon or LicenseState.GracePeriod => Tone.Warning,
        LicenseState.Expired or LicenseState.Invalid => Tone.Danger,
        _ => Tone.Neutral,
    };

    private void BuildMatrix(LicenseStatusDto s)
    {
        Editions.Clear();
        foreach (var e in EditionCatalog.Editions)
        {
            Editions.Add(new EditionColumn(e.Name, L["EditionTagline_" + e.Edition], e.Edition == s.EffectiveEdition));
        }

        Matrix.Clear();
        foreach (var f in EditionCatalog.Features)
        {
            var cells = EditionCatalog.Editions.Select(e => new MatrixCell(e.Features.Contains(f.Feature), e.Edition == s.EffectiveEdition, f.PlannedRelease)).ToList();
            Matrix.Add(new FeatureMatrixRow(
                L["Feature_" + f.Feature],
                L["FeatureDesc_" + f.Feature],
                f.PlannedRelease is null ? null : L.Format("License_PlannedFor", f.PlannedRelease),
                cells));
        }
    }
}
