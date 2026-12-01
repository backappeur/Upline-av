using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.ViewModels;

public sealed record ModuleItem(string ModuleId, string Name, string CategoryText, string StatusText, Tone Tone, string Detail, string? PlannedRelease)
{
    public static ModuleItem From(Contracts.Ipc.Payloads.ModuleHealthDto dto)
    {
        var l = LocalizationManager.Instance;
        var nameKey = "Module_" + dto.ModuleId;
        var name = l.Get(nameKey);
        var detail = dto.Status == ModuleStatus.Unavailable && dto.PlannedRelease is not null
            ? l.Format("Module_PlannedFor", dto.PlannedRelease)
            : dto.Status == ModuleStatus.NotLicensed ? NotLicensedText(dto.ModuleId)
            : dto.Message;
        return new ModuleItem(
            dto.ModuleId,
            name.StartsWith('[') ? dto.ModuleId : name,
            l.Get("Category_" + dto.Category),
            l.Get("ModuleStatus_" + dto.Status),
            ToneMapper.FromModuleStatus(dto.Status),
            detail,
            dto.PlannedRelease);
    }

    /// <summary>« Non inclus dans votre édition · HOME ou supérieure » (traduit).</summary>
    public static string NotLicensedText(string moduleId) =>
        Contracts.Licensing.EditionCatalog.ModuleFeatures.TryGetValue(moduleId, out var feature)
            ? LocalizationManager.Instance.Format("Module_NotLicensed", Contracts.Licensing.EditionCatalog.NameOf(Contracts.Licensing.EditionCatalog.MinimumEditionFor(feature)))
            : LocalizationManager.Instance.Format("Module_NotLicensed", "HOME");
}

public sealed record ActivityItem(string Time, string Title, string Message, string CategoryText, Tone Tone)
{
    public static ActivityItem From(Contracts.Ipc.Payloads.ActivityLogEntryDto dto)
    {
        var l = LocalizationManager.Instance;
        var tone = dto.Level switch
        {
            LogLevelKind.Warning => Tone.Warning,
            LogLevelKind.Error or LogLevelKind.Critical => Tone.Danger,
            _ => dto.EventType == "AgentStarted" ? Tone.Success : Tone.Info,
        };
        var title = l.Get("Event_" + dto.EventType);
        return new ActivityItem(
            dto.Timestamp.ToLocalTime().ToString("g", l.Culture),
            title.StartsWith('[') ? dto.EventType : title,
            dto.Message,
            l.Get("LogCategory_" + dto.Category),
            tone);
    }
}

public sealed record InfoLine(string Label, string Value);

public sealed record NavItem(string Key, string TitleKey, string Glyph, string? PlannedRelease, Func<PageViewModel> Factory)
{
    public string Title => LocalizationManager.Instance.Get(TitleKey);
}

public sealed record FeatureItem(string Glyph, string Title, string Description);

public sealed record LogCategoryOption(LogCategory? Value, string Label);
