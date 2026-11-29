using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using Upline.Security.Contracts.Platform;

namespace Upline.Security.Platform.Windows;

/// <summary>
/// Détection de la version et de l'édition Windows (client ou serveur) via le registre
/// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, en lecture seule.
/// </summary>
public sealed class WindowsPlatformInfoProvider : IPlatformInfoProvider
{
    private const string CurrentVersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private readonly Lazy<PlatformInfo> _info = new(Read);

    public PlatformInfo GetPlatformInfo() => _info.Value;

    private static PlatformInfo Read()
    {
        string? productName = null, displayVersion = null, build = null;
        var productType = WindowsProductType.NonWindows;

        if (OperatingSystem.IsWindows())
        {
            (productName, displayVersion, build, productType) = ReadRegistry();
        }

        return new PlatformInfo(
            OsDescription: RuntimeInformation.OSDescription,
            OsVersion: Environment.OSVersion.Version.ToString(),
            ProductName: productName,
            DisplayVersion: displayVersion,
            BuildNumber: build,
            ProductType: productType,
            Architecture: RuntimeInformation.OSArchitecture.ToString(),
            MachineName: Environment.MachineName,
            RuntimeVersion: RuntimeInformation.FrameworkDescription,
            Is64BitOperatingSystem: Environment.Is64BitOperatingSystem);
    }

    [SupportedOSPlatform("windows")]
    private static (string? ProductName, string? DisplayVersion, string? Build, WindowsProductType Type) ReadRegistry()
    {
        using var key = Registry.LocalMachine.OpenSubKey(CurrentVersionKey, writable: false);
        if (key is null)
        {
            return (null, null, null, WindowsProductType.Unknown);
        }

        var productName = key.GetValue("ProductName") as string;
        var displayVersion = key.GetValue("DisplayVersion") as string ?? key.GetValue("ReleaseId") as string;
        var build = key.GetValue("CurrentBuildNumber") as string ?? key.GetValue("CurrentBuild") as string;
        var installationType = key.GetValue("InstallationType") as string;

        return (NormalizeProductName(productName, build), displayVersion, build, ClassifyInstallationType(installationType));
    }

    /// <summary>
    /// Windows 11 conserve "Windows 10" dans ProductName : la build 22000+ permet de corriger le libellé.
    /// </summary>
    public static string? NormalizeProductName(string? productName, string? build)
    {
        if (productName is null)
        {
            return null;
        }

        if (int.TryParse(build, out var buildNumber) && buildNumber >= 22000 &&
            productName.StartsWith("Windows 10", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("Windows 11", productName.AsSpan("Windows 10".Length));
        }

        return productName;
    }

    public static WindowsProductType ClassifyInstallationType(string? installationType) =>
        installationType switch
        {
            null or "" => WindowsProductType.Unknown,
            var t when t.StartsWith("Server", StringComparison.OrdinalIgnoreCase) => WindowsProductType.Server,
            var t when t.Equals("Client", StringComparison.OrdinalIgnoreCase) => WindowsProductType.Client,
            _ => WindowsProductType.Unknown,
        };
}
