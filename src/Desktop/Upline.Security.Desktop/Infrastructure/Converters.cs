using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using Upline.Security.Contracts.Modules;

namespace Upline.Security.Desktop.Infrastructure;

public sealed class NullToCollapsedConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is null || (value is string s && string.IsNullOrEmpty(s)) ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is true) ^ Invert ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class ZeroToVisibleConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is int i && i == 0) ^ Invert ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>Teintes associées à un niveau de gravité visuelle.</summary>
public enum Tone
{
    Neutral,
    Success,
    Info,
    Warning,
    Danger,
}

public static class ToneMapper
{
    public static Tone FromModuleStatus(ModuleStatus status) => status switch
    {
        ModuleStatus.Healthy => Tone.Success,
        ModuleStatus.Starting => Tone.Info,
        ModuleStatus.Degraded => Tone.Warning,
        ModuleStatus.Faulted => Tone.Danger,
        ModuleStatus.NotLicensed => Tone.Warning,
        _ => Tone.Neutral,
    };
}

/// <summary>Tone → pinceau (paramètre "soft" pour le fond).</summary>
public sealed class ToneToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var soft = parameter as string == "soft";
        var key = (value is Tone t ? t : Tone.Neutral) switch
        {
            Tone.Success => soft ? "TealSoftBrush" : "TealBrush",
            Tone.Info => soft ? "PrimarySoftBrush" : "PrimaryBrush",
            Tone.Warning => soft ? "OrangeSoftBrush" : "OrangeBrush",
            Tone.Danger => soft ? "RedSoftBrush" : "RedBrush",
            _ => soft ? "Gray100Brush" : "Gray500Brush",
        };
        return Application.Current.TryFindResource(key) as Brush ?? Brushes.Gray;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class InverseBooleanConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not true;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not true;
}
