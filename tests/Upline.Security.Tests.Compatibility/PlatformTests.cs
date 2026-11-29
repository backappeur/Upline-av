using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;
using Upline.Security.Platform.Windows;

namespace Upline.Security.Tests.Compatibility;

public class PlatformTests
{
    [Theory]
    [InlineData("Windows 10 Pro", "22631", "Windows 11 Pro")]
    [InlineData("Windows 10 Enterprise", "19045", "Windows 10 Enterprise")]
    [InlineData("Windows Server 2022 Datacenter", "20348", "Windows Server 2022 Datacenter")]
    [InlineData("Windows Server 2025 Standard", "26100", "Windows Server 2025 Standard")]
    public void Product_name_is_corrected_for_windows_11(string raw, string build, string expected)
    {
        Assert.Equal(expected, WindowsPlatformInfoProvider.NormalizeProductName(raw, build));
    }

    [Theory]
    [InlineData("Client", WindowsProductType.Client)]
    [InlineData("Server", WindowsProductType.Server)]
    [InlineData("Server Core", WindowsProductType.Server)]
    [InlineData(null, WindowsProductType.Unknown)]
    [InlineData("Embedded", WindowsProductType.Unknown)]
    public void Installation_type_is_classified(string? installationType, WindowsProductType expected)
    {
        Assert.Equal(expected, WindowsPlatformInfoProvider.ClassifyInstallationType(installationType));
    }

    [Fact]
    public void Current_platform_is_detected_consistently()
    {
        var info = new WindowsPlatformInfoProvider().GetPlatformInfo();
        Assert.False(string.IsNullOrWhiteSpace(info.OsDescription));
        Assert.False(string.IsNullOrWhiteSpace(info.MachineName));
        if (OperatingSystem.IsWindows())
        {
            Assert.NotNull(info.ProductName);
            Assert.NotNull(info.BuildNumber);
            Assert.True(info.ProductType is WindowsProductType.Client or WindowsProductType.Server);
            Assert.True(info.Is64BitOperatingSystem, "UPLINE SECURITY cible uniquement Windows x64.");
        }
        else
        {
            Assert.Equal(WindowsProductType.NonWindows, info.ProductType);
        }
    }

    [Fact]
    public async Task Platform_module_reports_healthy_only_on_identified_windows()
    {
        var module = new PlatformWindowsModule(new WindowsPlatformInfoProvider(), SystemClock.Instance);
        var health = await module.GetHealthAsync(CancellationToken.None);
        Assert.Equal(OperatingSystem.IsWindows() ? ModuleStatus.Healthy : ModuleStatus.Degraded, health.Status);
    }

    [Fact]
    public void Data_directories_are_under_programdata_on_windows()
    {
        var root = UplinePaths.DefaultRoot();
        if (OperatingSystem.IsWindows())
        {
            Assert.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), root, StringComparison.OrdinalIgnoreCase);
        }

        var paths = new UplinePaths(root);
        Assert.Equal(7, paths.AllDirectories.Distinct().Count());
        Assert.All(paths.AllDirectories, d => Assert.True(PathValidator.IsWithin(root, d) || d == paths.Root));
    }
}
