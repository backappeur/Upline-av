using System.Windows.Data;
using System.Windows.Markup;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.Infrastructure;

/// <summary>Extension XAML : <c>{infra:Tr Cle}</c> lie un texte localisé qui suit la langue choisie.</summary>
[MarkupExtensionReturnType(typeof(object))]
public sealed class TrExtension : MarkupExtension
{
    public TrExtension()
    {
    }

    public TrExtension(string key)
    {
        Key = key;
    }

    [ConstructorArgument("key")]
    public string Key { get; set; } = string.Empty;

    public override object ProvideValue(IServiceProvider serviceProvider)
    {
        var binding = new Binding($"[{Key}]") { Source = LocalizationManager.Instance, Mode = BindingMode.OneWay };
        return binding.ProvideValue(serviceProvider);
    }
}
