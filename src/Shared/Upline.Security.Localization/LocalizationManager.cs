using System.ComponentModel;
using System.Globalization;
using System.Resources;

namespace Upline.Security.Localization;

/// <summary>
/// Accès aux chaînes FR/EN. L'indexeur est observable : une interface liée à
/// <c>[clé]</c> est mise à jour immédiatement lors d'un changement de langue.
/// </summary>
public sealed class LocalizationManager : INotifyPropertyChanged
{
    public static readonly CultureInfo French = CultureInfo.GetCultureInfo("fr-FR");
    public static readonly CultureInfo English = CultureInfo.GetCultureInfo("en-US");

    private static readonly ResourceManager Resources =
        new("Upline.Security.Localization.Resources.Strings", typeof(LocalizationManager).Assembly);

    private CultureInfo _culture = French;

    private LocalizationManager()
    {
    }

    public static LocalizationManager Instance { get; } = new();

    public static IReadOnlyList<CultureInfo> SupportedCultures { get; } = [French, English];

    public event PropertyChangedEventHandler? PropertyChanged;

    public event EventHandler? CultureChanged;

    public CultureInfo Culture => _culture;

    public string this[string key] => Get(key);

    public string Get(string key) =>
        Resources.GetString(key, _culture) ?? $"[{key}]";

    public string Format(string key, params object?[] args) =>
        string.Format(_culture, Get(key), args);

    public void SetCulture(CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(culture);
        var supported = SupportedCultures.FirstOrDefault(c => c.TwoLetterISOLanguageName == culture.TwoLetterISOLanguageName) ?? French;
        if (Equals(supported, _culture))
        {
            return;
        }

        _culture = supported;
        CultureInfo.DefaultThreadCurrentUICulture = supported;
        CultureInfo.DefaultThreadCurrentCulture = supported;
        CultureInfo.CurrentUICulture = supported;
        CultureInfo.CurrentCulture = supported;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Culture)));
        CultureChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Toutes les clés de la ressource neutre (utilisé par les tests de complétude).</summary>
    public static IReadOnlyList<string> GetAllKeys(CultureInfo culture)
    {
        var set = Resources.GetResourceSet(culture, createIfNotExists: true, tryParents: false);
        return set is null ? [] : set.Cast<System.Collections.DictionaryEntry>().Select(e => (string)e.Key).Order(StringComparer.Ordinal).ToList();
    }
}
