using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;

namespace Upline.Security.Protection.Ransomware.Windows;

/// <summary>Identification, gel (NtSuspendProcess) et arrêt d'arbre de processus sous Windows.</summary>
public sealed class WindowsProcessController : IProcessController
{
    public ProcessIdentity? Describe(int processId)
    {
        if (!OperatingSystem.IsWindows() || processId <= 4)
        {
            return null;
        }

        var image = QueryImage(processId);
        if (image is not null)
        {
            return new ProcessIdentity(processId, Path.GetFileNameWithoutExtension(image), image);
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            return new ProcessIdentity(processId, process.ProcessName, null);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    public bool Suspend(int processId)
    {
        if (!OperatingSystem.IsWindows() || processId <= 4 || processId == Environment.ProcessId)
        {
            return false;
        }

        return SuspendCore(processId);
    }

    public bool Terminate(int processId)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            process.Kill(entireProcessTree: true);
            return process.WaitForExit(5000);
        }
        catch (ArgumentException)
        {
            // Le processus n'existe plus.
            return true;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException or AggregateException)
        {
            return OperatingSystem.IsWindows() && TerminateCore(processId);
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? QueryImage(int processId)
    {
        using var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, (uint)processId);
        if (handle.IsInvalid)
        {
            return null;
        }

        var buffer = new char[32768];
        var size = (uint)buffer.Length;
        return NativeMethods.QueryFullProcessImageName(handle, 0, buffer, ref size) ? new string(buffer, 0, (int)size) : null;
    }

    [SupportedOSPlatform("windows")]
    private static bool SuspendCore(int processId)
    {
        using var handle = NativeMethods.OpenProcess(NativeMethods.ProcessSuspendResume, false, (uint)processId);
        return !handle.IsInvalid && NativeMethods.NtSuspendProcess(handle) >= 0;
    }

    [SupportedOSPlatform("windows")]
    private static bool TerminateCore(int processId)
    {
        using var handle = NativeMethods.OpenProcess(NativeMethods.ProcessTerminate, false, (uint)processId);
        return !handle.IsInvalid && NativeMethods.TerminateProcess(handle, 0xC0000022);
    }
}
