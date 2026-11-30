using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Upline.Security.Protection.Realtime;

/// <summary>Plateformes sans observation des processus : la surveillance des exécutions est déclarée indisponible.</summary>
public sealed class UnsupportedProcessStartSource : IProcessStartSource
{
    public bool IsSupported => false;

    public bool IsRunning => false;

    public bool TryStart(Action<ProcessStartEvent> onStart, out string message)
    {
        message = "Surveillance des exécutions indisponible sur cette plateforme (Windows requis).";
        return false;
    }

    public void Stop()
    {
    }

    public bool TryTerminate(int processId, string expectedImagePath, out string? error)
    {
        error = "Non pris en charge sur cette plateforme.";
        return false;
    }

    public void Dispose()
    {
    }

    /// <summary>Source adaptée au système courant.</summary>
    public static IProcessStartSource ForCurrentPlatform() =>
        OperatingSystem.IsWindows() ? new WmiProcessStartSource() : new UnsupportedProcessStartSource();
}

/// <summary>
/// Observation des démarrages de processus via WMI (Win32_ProcessStartTrace, droits administrateur
/// requis : le service s'exécute en LocalSystem). Le chemin de l'image est lu avec
/// QueryFullProcessImageName, sans ouvrir le processus en écriture.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WmiProcessStartSource : IProcessStartSource
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private readonly Lock _gate = new();
    private ManagementEventWatcher? _watcher;
    private Action<ProcessStartEvent>? _callback;

    public bool IsSupported => true;

    public bool IsRunning { get; private set; }

    public bool TryStart(Action<ProcessStartEvent> onStart, out string message)
    {
        ArgumentNullException.ThrowIfNull(onStart);
        lock (_gate)
        {
            StopCore();
            try
            {
                _callback = onStart;
                _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ProcessName FROM Win32_ProcessStartTrace"));
                _watcher.EventArrived += OnEventArrived;
                _watcher.Start();
                IsRunning = true;
                message = "Exécutions surveillées (WMI Win32_ProcessStartTrace).";
                return true;
            }
            catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException or PlatformNotSupportedException)
            {
                StopCore();
                message = $"Surveillance des exécutions indisponible : {ex.Message}";
                return false;
            }
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            StopCore();
        }
    }

    public bool TryTerminate(int processId, string expectedImagePath, out string? error)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            var image = GetImagePath(processId);
            if (image is null || !string.Equals(Path.GetFullPath(image), Path.GetFullPath(expectedImagePath), StringComparison.OrdinalIgnoreCase))
            {
                error = "Le processus n'exécute plus le fichier détecté.";
                return false;
            }

            process.Kill(entireProcessTree: false);

            // Laisse le système libérer l'image avant la mise en quarantaine.
            process.WaitForExit(TimeSpan.FromSeconds(3));
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            error = ex is ArgumentException ? "Le processus est déjà terminé." : ex.Message;
            return false;
        }
    }

    public void Dispose() => Stop();

    internal static string? GetImagePath(int processId)
    {
        using var handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        if (handle.IsInvalid)
        {
            return null;
        }

        var buffer = new char[32768];
        var size = (uint)buffer.Length;
        return QueryFullProcessImageName(handle, 0, buffer, ref size) ? new string(buffer, 0, (int)size) : null;
    }

    private void StopCore()
    {
        IsRunning = false;
        if (_watcher is null)
        {
            return;
        }

        _watcher.EventArrived -= OnEventArrived;
        try
        {
            _watcher.Stop();
        }
        catch (Exception ex) when (ex is ManagementException or COMException)
        {
            // Arrêt de la surveillance : une erreur WMI à ce stade est sans conséquence.
            _ = ex;
        }

        _watcher.Dispose();
        _watcher = null;
    }

    private void OnEventArrived(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var pid = Convert.ToInt32(e.NewEvent["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
            var name = e.NewEvent["ProcessName"] as string ?? string.Empty;
            _callback?.Invoke(new ProcessStartEvent(pid, name, GetImagePath(pid)));
        }
        catch (Exception ex) when (ex is ManagementException or InvalidCastException or FormatException or OverflowException)
        {
            // Événement WMI mal formé : ignoré.
            _ = ex;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, [Out] char[] exeName, ref uint size);
}
