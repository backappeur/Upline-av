using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

/// <summary>Ligne d'analyse planifiée affichée (textes localisés).</summary>
public sealed partial class ScheduleRow : ObservableObject
{
    public ScheduleRow(ScheduledScanDto dto, LocalizationManager l)
    {
        Dto = dto;
        IsEnabled = dto.IsEnabled;
        TypeText = dto.ScanType == ScanType.Full ? l["ScanType_Full"] : l["ScanType_Quick"];
        RecurrenceText = dto.Frequency switch
        {
            ScheduleFrequency.Daily => l.Format("Schedule_EveryDayAt", dto.Time),
            ScheduleFrequency.Weekdays => l.Format("Schedule_WeekdaysAt", dto.Time),
            _ => l.Format("Schedule_EveryWeekAt", l.Culture.DateTimeFormat.GetDayName(dto.Day ?? DayOfWeek.Sunday), dto.Time),
        };
        NextRunText = dto.IsEnabled && dto.NextRunAt is { } next ? next.ToLocalTime().ToString("f", l.Culture) : l["Schedule_NotPlanned"];
        LastRunText = dto.LastRunAt?.ToLocalTime().ToString("g", l.Culture) ?? l["Common_Never"];
        Glyph = dto.ScanType == ScanType.Full ? "" : "";
        StatusText = dto.IsEnabled ? l["Schedule_StatusActive"] : l["Schedule_StatusDisabled"];
    }

    public ScheduledScanDto Dto { get; }

    public string StatusText { get; }

    public Guid Id => Dto.Id;

    public string TypeText { get; }

    public string RecurrenceText { get; }

    public string NextRunText { get; }

    public string LastRunText { get; }

    public string Glyph { get; }

    /// <summary>État affiché par l'interrupteur ; la page l'envoie au service (schedule.update).</summary>
    [ObservableProperty]
    public partial bool IsEnabled { get; set; }

    public Tone StatusTone => Dto.IsEnabled ? Tone.Success : Tone.Neutral;
}

/// <summary>
/// Analyses planifiées : liste réelle (schedule.get), ajout, modification, activation et
/// suppression (administrateur). L'exécution est assurée par le service, même interface fermée.
/// </summary>
public sealed partial class ScheduleViewModel : PageViewModel
{
    public ScheduleViewModel(AgentConnection connection)
        : base(connection)
    {
        Frequencies =
        [
            new(ScheduleFrequency.Daily, L["Schedule_Daily"]),
            new(ScheduleFrequency.Weekdays, L["Schedule_Weekdays"]),
            new(ScheduleFrequency.Weekly, L["Schedule_Weekly"]),
        ];
        var firstDay = L.Culture.DateTimeFormat.FirstDayOfWeek;
        Days = Enumerable.Range(0, 7).Select(i => (DayOfWeek)(((int)firstDay + i) % 7))
            .Select(d => new ChoiceOption<DayOfWeek>(d, L.Culture.TextInfo.ToTitleCase(L.Culture.DateTimeFormat.GetDayName(d)))).ToList();
        ScanTypes = [new(ScanType.Quick, L["ScanType_Quick"]), new(ScanType.Full, L["ScanType_Full"])];
        ResetForm();
    }

    public IReadOnlyList<ChoiceOption<ScheduleFrequency>> Frequencies { get; }

    public IReadOnlyList<ChoiceOption<DayOfWeek>> Days { get; }

    public IReadOnlyList<ChoiceOption<ScanType>> ScanTypes { get; }

    public ObservableCollection<ScheduleRow> Items { get; } = [];

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial int ActiveCount { get; set; }

    [ObservableProperty]
    public partial string NextRunSummary { get; set; } = "—";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWeekly))]
    public partial ChoiceOption<ScheduleFrequency> SelectedFrequency { get; set; } = null!;

    [ObservableProperty]
    public partial ChoiceOption<DayOfWeek> SelectedDay { get; set; } = null!;

    [ObservableProperty]
    public partial ChoiceOption<ScanType> SelectedScanType { get; set; } = null!;

    [ObservableProperty]
    public partial string Time { get; set; } = "12:30";

    /// <summary>Planification en cours de modification (null : ajout).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditing), nameof(FormTitle), nameof(SubmitText))]
    public partial Guid? EditingId { get; set; }

    [ObservableProperty]
    public partial string? Message { get; set; }

    [ObservableProperty]
    public partial Tone MessageTone { get; set; } = Tone.Success;

    [ObservableProperty]
    public partial ConfirmationRequest? Confirmation { get; set; }

    public bool IsWeekly => SelectedFrequency?.Value == ScheduleFrequency.Weekly;

    public bool IsEditing => EditingId is not null;

    public string FormTitle => IsEditing ? L["Schedule_EditTitle"] : L["Schedule_AddTitle"];

    public string SubmitText => IsEditing ? L["Common_Save"] : L["Schedule_Add"];

    public bool CanAddMore => Items.Count < ScheduledScanCreateRequest.MaxSchedules;

    [RelayCommand]
    public async Task SubmitAsync()
    {
        var day = IsWeekly ? SelectedDay.Value : (DayOfWeek?)null;
        var time = Time.Trim();
        IReadOnlyList<string> errors = ScheduleValidation.Validate(SelectedFrequency.Value, day, time, SelectedScanType.Value);
        if (errors.Count > 0)
        {
            Show(Tone.Danger, string.Join(" ", errors));
            return;
        }

        var editing = EditingId;
        var ok = editing is { } id
            ? await SendAsync<ScheduledScanDto>(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(id, SelectedFrequency.Value, day, time, Items.FirstOrDefault(i => i.Id == id)?.IsEnabled ?? true, SelectedScanType.Value))
            : await SendAsync<ScheduledScanDto>(Operations.ScheduleCreate, new ScheduledScanCreateRequest(SelectedFrequency.Value, day, time, SelectedScanType.Value));
        if (ok)
        {
            ResetForm();
            await RefreshAsync();
            Show(Tone.Success, editing is null ? L["Schedule_Added"] : L["Schedule_Saved"]);
        }
    }

    [RelayCommand]
    private void Edit(ScheduleRow row)
    {
        EditingId = row.Id;
        SelectedScanType = ScanTypes.First(t => t.Value == row.Dto.ScanType);
        SelectedFrequency = Frequencies.First(f => f.Value == row.Dto.Frequency);
        SelectedDay = Days.First(d => d.Value == (row.Dto.Day ?? DayOfWeek.Sunday));
        Time = row.Dto.Time;
        Message = null;
    }

    [RelayCommand]
    private void CancelEdit()
    {
        ResetForm();
        Message = null;
    }

    [RelayCommand]
    private async Task ToggleAsync(ScheduleRow row)
    {
        var d = row.Dto;
        var ok = await SendAsync<ScheduledScanDto>(Operations.ScheduleUpdate, new ScheduledScanUpdateRequest(d.Id, d.Frequency, d.Day, d.Time, row.IsEnabled, d.ScanType));
        if (ok)
        {
            Show(Tone.Success, row.IsEnabled ? L["Schedule_EnabledMessage"] : L["Schedule_DisabledMessage"]);
        }

        await RefreshAsync();
    }

    [RelayCommand]
    private void Delete(ScheduleRow row) =>
        Confirmation = new ConfirmationRequest(
            L["Schedule_DeleteTitle"],
            L.Format("Schedule_DeleteMessage", row.TypeText, row.RecurrenceText),
            L["Common_Delete"],
            Tone.Danger,
            async () =>
            {
                if (await SendAsync<ScheduleIdRequest>(Operations.ScheduleDelete, new ScheduleIdRequest(row.Id)))
                {
                    if (EditingId == row.Id)
                    {
                        ResetForm();
                    }

                    await RefreshAsync();
                    Show(Tone.Success, L["Schedule_Deleted"]);
                }
            });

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

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        var list = await Connection.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, cancellationToken);
        Items.Clear();
        foreach (var dto in list)
        {
            Items.Add(new ScheduleRow(dto, L));
        }

        ActiveCount = list.Count(s => s.IsEnabled);
        var next = list.Where(s => s.IsEnabled && s.NextRunAt is not null).OrderBy(s => s.NextRunAt).FirstOrDefault();
        NextRunSummary = next?.NextRunAt?.ToLocalTime().ToString("f", L.Culture) ?? L["Schedule_NoneActive"];
        OnPropertyChanged(nameof(CanAddMore));
    }

    private void ResetForm()
    {
        EditingId = null;
        SelectedScanType = ScanTypes[0];
        SelectedFrequency = Frequencies[0];
        SelectedDay = Days.First(d => d.Value == DayOfWeek.Sunday);
        Time = "12:30";
    }

    private void Show(Tone tone, string message)
    {
        MessageTone = tone;
        Message = message;
    }

    private async Task<bool> SendAsync<T>(string operation, object payload)
    {
        Message = null;
        try
        {
            await Connection.SendAsync<T>(operation, payload);
            return true;
        }
        catch (AgentRequestException ex)
        {
            Show(Tone.Danger, ex.ErrorCode == ErrorCodes.AccessDenied ? L["Schedule_AdminRequired"] : ex.Message);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            Show(Tone.Danger, L["Error_NotConnected"]);
        }

        return false;
    }
}

/// <summary>Type d'exclusion proposé dans le formulaire (dossier et fichier partagent la nature « chemin »).</summary>
public enum ExclusionInputKind
{
    Folder,
    File,
    Extension,
    Sha256,
}

/// <summary>Ligne d'exclusion affichée.</summary>
public sealed partial class ExclusionRow : ObservableObject
{
    public ExclusionRow(ExclusionDto dto, LocalizationManager l)
    {
        Dto = dto;
        IsEnabled = dto.IsEnabled;
        var looksLikeFile = dto.Kind == ExclusionKind.Path && Path.HasExtension(dto.Value) && !Directory.Exists(dto.Value);
        (KindText, Glyph) = dto.Kind switch
        {
            ExclusionKind.Path when looksLikeFile => (l["Exclusions_KindFile"], ""),
            ExclusionKind.Path => (l["Exclusions_KindFolder"], ""),
            ExclusionKind.Extension => (l["Exclusions_KindExtension"], ""),
            ExclusionKind.Sha256 => (l["Exclusions_KindHash"], ""),
            _ => (dto.Kind.ToString(), ""),
        };
        ScopeText = dto.Scope switch
        {
            ExclusionScope.Scan => l["Exclusions_ScopeScan"],
            ExclusionScope.Realtime => l["Exclusions_ScopeRealtime"],
            _ => l["Exclusions_ScopeAll"],
        };
        DetailsText = l.Format("Exclusions_AddedBy", dto.CreatedBy, dto.CreatedAt.ToLocalTime().ToString("g", l.Culture))
            + (string.IsNullOrWhiteSpace(dto.Reason) ? string.Empty : " · " + dto.Reason);
    }

    public ExclusionDto Dto { get; }

    public Guid Id => Dto.Id;

    public string Value => Dto.Value;

    public string KindText { get; }

    public string ScopeText { get; }

    public string DetailsText { get; }

    public string Glyph { get; }

    [ObservableProperty]
    public partial bool IsEnabled { get; set; }
}

/// <summary>
/// Exclusions : dossiers, fichiers, extensions et empreintes ignorés par le moteur d'analyse.
/// La validation définitive est faite par le service (dossiers système, extensions exécutables refusés).
/// </summary>
public sealed partial class ExclusionsViewModel : PageViewModel
{
    private readonly IFileDialogs _dialogs;

    public ExclusionsViewModel(AgentConnection connection, IFileDialogs dialogs)
        : base(connection)
    {
        _dialogs = dialogs;
        Kinds =
        [
            new(ExclusionInputKind.Folder, L["Exclusions_KindFolder"]),
            new(ExclusionInputKind.File, L["Exclusions_KindFile"]),
            new(ExclusionInputKind.Extension, L["Exclusions_KindExtension"]),
            new(ExclusionInputKind.Sha256, L["Exclusions_KindHash"]),
        ];
        Scopes = [new(ExclusionScope.All, L["Exclusions_ScopeAll"]), new(ExclusionScope.Scan, L["Exclusions_ScopeScan"])];
        SelectedKind = Kinds[0];
        SelectedScope = Scopes[0];
    }

    public IReadOnlyList<ChoiceOption<ExclusionInputKind>> Kinds { get; }

    public IReadOnlyList<ChoiceOption<ExclusionScope>> Scopes { get; }

    public ObservableCollection<ExclusionRow> Items { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanBrowse), nameof(ValueHint))]
    public partial ChoiceOption<ExclusionInputKind> SelectedKind { get; set; }

    [ObservableProperty]
    public partial ChoiceOption<ExclusionScope> SelectedScope { get; set; }

    [ObservableProperty]
    public partial string Value { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string Reason { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsAdministrator { get; set; }

    [ObservableProperty]
    public partial int TotalCount { get; set; }

    [ObservableProperty]
    public partial int FolderCount { get; set; }

    [ObservableProperty]
    public partial int ExtensionCount { get; set; }

    [ObservableProperty]
    public partial int HashCount { get; set; }

    [ObservableProperty]
    public partial string? Message { get; set; }

    [ObservableProperty]
    public partial Tone MessageTone { get; set; } = Tone.Success;

    [ObservableProperty]
    public partial ConfirmationRequest? Confirmation { get; set; }

    public bool CanBrowse => SelectedKind.Value is ExclusionInputKind.Folder or ExclusionInputKind.File;

    public string ValueHint => SelectedKind.Value switch
    {
        ExclusionInputKind.Folder => L["Exclusions_HintFolder"],
        ExclusionInputKind.File => L["Exclusions_HintFile"],
        ExclusionInputKind.Extension => L["Exclusions_HintExtension"],
        _ => L["Exclusions_HintHash"],
    };

    [RelayCommand]
    private void Browse()
    {
        if (SelectedKind.Value == ExclusionInputKind.Folder)
        {
            var folders = _dialogs.PickFolders(L["Exclusions_PickFolder"]);
            if (folders.Count > 0)
            {
                Value = folders[0];
            }
        }
        else if (_dialogs.PickFile(L["Exclusions_PickFile"]) is { } file)
        {
            Value = file;
        }
    }

    [RelayCommand]
    public async Task AddAsync()
    {
        var kind = SelectedKind.Value switch
        {
            ExclusionInputKind.Extension => ExclusionKind.Extension,
            ExclusionInputKind.Sha256 => ExclusionKind.Sha256,
            _ => ExclusionKind.Path,
        };

        // Contrôle immédiat côté interface ; le service revalide toujours.
        if (!ExclusionRules.TryNormalize(kind, Value, out _, out var error))
        {
            Show(Tone.Danger, error);
            return;
        }

        var request = new ExclusionAddRequest(kind, Value.Trim(), SelectedScope.Value, string.IsNullOrWhiteSpace(Reason) ? null : Reason.Trim());
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            Show(Tone.Danger, string.Join(" ", errors));
            return;
        }

        if (await SendAsync<ExclusionDto>(Operations.ExclusionsAdd, request))
        {
            Value = string.Empty;
            Reason = string.Empty;
            await RefreshAsync();
            Show(Tone.Success, L["Exclusions_Added"]);
        }
    }

    [RelayCommand]
    private async Task ToggleAsync(ExclusionRow row)
    {
        if (await SendAsync<ExclusionDto>(Operations.ExclusionsUpdate, new ExclusionUpdateRequest(row.Id, row.IsEnabled)))
        {
            Show(Tone.Success, row.IsEnabled ? L["Exclusions_EnabledMessage"] : L["Exclusions_DisabledMessage"]);
        }

        await RefreshAsync();
    }

    [RelayCommand]
    private void Remove(ExclusionRow row) =>
        Confirmation = new ConfirmationRequest(
            L["Exclusions_RemoveTitle"],
            L.Format("Exclusions_RemoveMessage", row.Value),
            L["Common_Delete"],
            Tone.Warning,
            async () =>
            {
                if (await SendAsync<ExclusionIdRequest>(Operations.ExclusionsRemove, new ExclusionIdRequest(row.Id)))
                {
                    await RefreshAsync();
                    Show(Tone.Success, L["Exclusions_Removed"]);
                }
            });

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

    protected override async Task LoadAsync(CancellationToken cancellationToken)
    {
        var health = await Connection.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken);
        IsAdministrator = health.Client.IsAdministrator;
        var list = await Connection.SendAsync<List<ExclusionDto>>(Operations.ExclusionsList, null, cancellationToken);
        Items.Clear();
        foreach (var dto in list)
        {
            Items.Add(new ExclusionRow(dto, L));
        }

        TotalCount = list.Count;
        FolderCount = list.Count(e => e.Kind == ExclusionKind.Path);
        ExtensionCount = list.Count(e => e.Kind == ExclusionKind.Extension);
        HashCount = list.Count(e => e.Kind == ExclusionKind.Sha256);
    }

    private void Show(Tone tone, string message)
    {
        MessageTone = tone;
        Message = message;
    }

    private async Task<bool> SendAsync<T>(string operation, object payload)
    {
        Message = null;
        try
        {
            await Connection.SendAsync<T>(operation, payload);
            return true;
        }
        catch (AgentRequestException ex)
        {
            Show(Tone.Danger, ex.ErrorCode == ErrorCodes.AccessDenied ? L["Exclusions_AdminRequired"] : ex.Message);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            Show(Tone.Danger, L["Error_NotConnected"]);
        }

        return false;
    }
}
