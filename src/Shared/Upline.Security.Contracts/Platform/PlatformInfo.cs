namespace Upline.Security.Contracts.Platform;

public enum WindowsProductType
{
    Unknown = 0,
    Client = 1,
    Server = 2,
    NonWindows = 3,
}

/// <summary>Informations sur le système hôte, lues par le service.</summary>
public sealed record PlatformInfo(
    string OsDescription,
    string OsVersion,
    string? ProductName,
    string? DisplayVersion,
    string? BuildNumber,
    WindowsProductType ProductType,
    string Architecture,
    string MachineName,
    string RuntimeVersion,
    bool Is64BitOperatingSystem);

public interface IPlatformInfoProvider
{
    PlatformInfo GetPlatformInfo();
}
