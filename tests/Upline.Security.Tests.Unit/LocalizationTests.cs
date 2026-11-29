using System.Globalization;
using Upline.Security.Localization;

namespace Upline.Security.Tests.Unit;

public class LocalizationTests
{
    [Fact]
    public void French_and_english_resources_have_the_same_keys()
    {
        var neutral = LocalizationManager.GetAllKeys(CultureInfo.InvariantCulture);
        var french = LocalizationManager.GetAllKeys(CultureInfo.GetCultureInfo("fr"));
        Assert.NotEmpty(neutral);
        Assert.Equal(neutral, french);
    }

    [Fact]
    public void Switching_culture_changes_strings()
    {
        var manager = LocalizationManager.Instance;
        manager.SetCulture(CultureInfo.GetCultureInfo("fr-FR"));
        var fr = manager["Nav_Settings"];
        manager.SetCulture(CultureInfo.GetCultureInfo("en-US"));
        var en = manager["Nav_Settings"];
        manager.SetCulture(CultureInfo.GetCultureInfo("fr-FR"));

        Assert.Equal("Paramètres", fr);
        Assert.Equal("Settings", en);
    }

    [Fact]
    public void Unknown_key_is_visible_not_silent()
    {
        Assert.Equal("[Does_Not_Exist]", LocalizationManager.Instance["Does_Not_Exist"]);
    }

    [Fact]
    public void Every_module_and_status_has_a_label()
    {
        var keys = LocalizationManager.GetAllKeys(CultureInfo.InvariantCulture).ToHashSet();
        foreach (var status in Enum.GetNames<Upline.Security.Contracts.Modules.ModuleStatus>())
        {
            Assert.Contains("ModuleStatus_" + status, keys);
        }

        foreach (var category in Enum.GetNames<Upline.Security.Contracts.Logging.LogCategory>())
        {
            Assert.Contains("LogCategory_" + category, keys);
        }

        foreach (var component in Enum.GetNames<Upline.Security.Contracts.Protection.ProtectionComponent>())
        {
            Assert.Contains("Component_" + component, keys);
            Assert.Contains("ComponentDesc_" + component, keys);
        }
    }
}
