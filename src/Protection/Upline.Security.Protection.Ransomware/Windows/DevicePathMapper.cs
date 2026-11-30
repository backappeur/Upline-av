using System.Runtime.Versioning;

namespace Upline.Security.Protection.Ransomware.Windows;

/// <summary>
/// Convertit les chemins noyau (\Device\HarddiskVolume3\Users\…) des événements ETW en chemins Win32
/// (C:\Users\…). La table des volumes est rafraîchie périodiquement (lecteurs ajoutés ou retirés).
/// </summary>
public sealed class DevicePathMapper
{
    private readonly Func<IReadOnlyList<(string Drive, string Device)>> _loader;
    private readonly Lock _lock = new();
    private (string Drive, string Device)[] _map = [];
    private DateTime _loadedAt = DateTime.MinValue;

    public DevicePathMapper(Func<IReadOnlyList<(string Drive, string Device)>>? loader = null)
    {
        _loader = loader ?? LoadFromSystem;
    }

    public string? ToWin32(string? ntPath)
    {
        if (string.IsNullOrEmpty(ntPath))
        {
            return null;
        }

        if (ntPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            ntPath = ntPath[4..];
        }

        if (ntPath.Length >= 3 && char.IsAsciiLetter(ntPath[0]) && ntPath[1] == ':' && ntPath[2] == '\\')
        {
            return ntPath;
        }

        if (ntPath.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + ntPath[@"\Device\Mup\".Length..];
        }

        var result = Translate(ntPath);
        if (result is null && DateTime.UtcNow - _loadedAt > TimeSpan.FromSeconds(10))
        {
            Reload();
            result = Translate(ntPath);
        }

        return result;
    }

    public void Reload()
    {
        var entries = _loader().OrderByDescending(e => e.Device.Length).ToArray();
        lock (_lock)
        {
            _map = entries;
            _loadedAt = DateTime.UtcNow;
        }
    }

    private string? Translate(string ntPath)
    {
        (string Drive, string Device)[] map;
        lock (_lock)
        {
            map = _map;
        }

        foreach (var (drive, device) in map)
        {
            if (ntPath.StartsWith(device, StringComparison.OrdinalIgnoreCase)
                && (ntPath.Length == device.Length || ntPath[device.Length] == '\\'))
            {
                return drive + (ntPath.Length == device.Length ? "\\" : ntPath[device.Length..]);
            }
        }

        return null;
    }

    private static List<(string Drive, string Device)> LoadFromSystem()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        return Query();
    }

    [SupportedOSPlatform("windows")]
    private static List<(string Drive, string Device)> Query()
    {
        var result = new List<(string, string)>();
        var buffer = new char[1024];
        foreach (var root in Environment.GetLogicalDrives())
        {
            var drive = root.TrimEnd('\\');
            var length = NativeMethods.QueryDosDevice(drive, buffer, (uint)buffer.Length);
            if (length > 0)
            {
                var target = new string(buffer, 0, Array.IndexOf(buffer, '\0') is var i and >= 0 ? i : (int)length);
                result.Add((drive, target));
            }
        }

        return result;
    }
}
