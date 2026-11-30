using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace Upline.Security.Protection.Ransomware.Windows;

/// <summary>
/// Session ETW temps réel sur le fournisseur noyau Microsoft-Windows-Kernel-File : chaque ouverture,
/// écriture, suppression et renommage est attribué au processus émetteur (en-tête ETW), ce qu'aucune
/// API de surveillance de dossier (FileSystemWatcher) ne permet. Nécessite SYSTEM ou administrateur.
/// Seuls les événements situés dans les dossiers protégés sont transmis.
/// </summary>
public sealed class EtwFileActivitySource(string sessionName) : IFileActivitySource
{
    public static readonly Guid KernelFileProvider = new("edd08927-9cc4-4e65-b970-c2560fb5c289");

    private const int EventCreate = 12;
    private const int EventWrite = 16;
    private const int EventDeletePath = 26;
    private const int EventRenamePath = 27;
    private const int EventCreateNewFile = 30;

    // KERNEL_FILE_KEYWORD_CREATE | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE
    private const ulong Keywords = 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;
    private const int MaxTrackedHandles = 200_000;

    private readonly DevicePathMapper _mapper = new();
    private readonly ConcurrentDictionary<ulong, string> _openFiles = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _flushTimer;
    private Func<string, bool> _isInScope = _ => false;
    private Action<FileActivityEvent> _onEvent = _ => { };

    public bool IsSupported => OperatingSystem.IsWindows();

    public bool IsRunning => _session is not null && _thread is { IsAlive: true };

    public long LostEvents => _session?.EventsLost ?? 0;

    public void Start(Func<string, bool> isInScope, Action<FileActivityEvent> onEvent)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("La protection anti-ransomware repose sur le traçage noyau ETW de Windows : indisponible sur cette plateforme.");
        }

        if (TraceEventSession.IsElevated() != true)
        {
            throw new UnauthorizedAccessException("Droits SYSTEM ou administrateur requis pour la surveillance noyau des fichiers.");
        }

        Stop();
        _isInScope = isInScope;
        _onEvent = onEvent;
        _mapper.Reload();

        var session = new TraceEventSession(sessionName, TraceEventSessionOptions.Create)
        {
            StopOnDispose = true,
            BufferSizeMB = 64,
        };
        try
        {
            session.EnableProvider(KernelFileProvider, TraceEventLevel.Verbose, Keywords);
            var parser = new RegisteredTraceEventParser(session.Source);
            parser.All += OnEvent;
            _session = session;
            _thread = new Thread(() => Process(session))
            {
                IsBackground = true,
                Name = "UPLINE anti-ransomware ETW",
            };
            _thread.Start();

            // Les tampons temps réel ne sont livrés qu'une fois pleins ou chaque seconde : un vidage
            // forcé toutes les 200 ms réduit le délai entre l'écriture d'un fichier et la réaction.
            _flushTimer = new Timer(_ => FlushQuietly(session), null, TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(200));
        }
        catch
        {
            session.Dispose();
            _session = null;
            throw;
        }
    }

    public void Stop()
    {
        _flushTimer?.Dispose();
        _flushTimer = null;
        var session = _session;
        _session = null;
        if (session is not null)
        {
            try
            {
                session.Source.StopProcessing();
            }
            catch (ObjectDisposedException)
            {
            }

            session.Dispose();
        }

        _thread?.Join(TimeSpan.FromSeconds(5));
        _thread = null;
        _openFiles.Clear();
    }

    public void Dispose() => Stop();

    private static void FlushQuietly(TraceEventSession session)
    {
        try
        {
            session.Flush();
        }
#pragma warning disable CA1031 // Vidage opportuniste : une session en cours d'arrêt est ignorée.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    private static void Process(TraceEventSession session)
    {
        try
        {
            session.Source.Process();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void OnEvent(TraceEvent data)
    {
        try
        {
            switch ((int)data.ID)
            {
                case EventCreate:
                case EventCreateNewFile:
                    OnCreate(data);
                    break;
                case EventWrite:
                    if (_openFiles.TryGetValue(Pointer(data, "FileObject"), out var written))
                    {
                        Emit(data, FileActivityKind.Written, written, null);
                    }

                    break;
                case EventDeletePath:
                    if (_mapper.ToWin32(data.PayloadByName("FilePath") as string) is { } deleted && _isInScope(deleted))
                    {
                        Emit(data, FileActivityKind.Deleted, deleted, null);
                    }

                    break;
                case EventRenamePath:
                    OnRename(data);
                    break;
            }
        }
#pragma warning disable CA1031 // Un événement malformé ne doit jamais interrompre la session.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    private void OnCreate(TraceEvent data)
    {
        var fileObject = Pointer(data, "FileObject");
        if (fileObject == 0)
        {
            return;
        }

        var path = _mapper.ToWin32(data.PayloadByName("FileName") as string);
        if (path is null || !_isInScope(path))
        {
            // L'adresse d'un FILE_OBJECT est réutilisée : on oublie l'ancienne association.
            _openFiles.TryRemove(fileObject, out _);
            return;
        }

        if (_openFiles.Count > MaxTrackedHandles)
        {
            _openFiles.Clear();
        }

        _openFiles[fileObject] = path;
        if ((int)data.ID == EventCreateNewFile)
        {
            Emit(data, FileActivityKind.Created, path, null);
        }
    }

    private void OnRename(TraceEvent data)
    {
        var fileObject = Pointer(data, "FileObject");
        var target = _mapper.ToWin32(data.PayloadByName("FilePath") as string);
        _openFiles.TryGetValue(fileObject, out var opened);
        if (target is null && opened is null)
        {
            return;
        }

        // L'ancien nom est celui sous lequel le fichier a été ouvert ; FilePath porte la destination.
        string? oldPath = opened;
        string? newPath = target;
        if (oldPath is not null && newPath is not null && string.Equals(oldPath, newPath, StringComparison.OrdinalIgnoreCase))
        {
            newPath = null;
        }

        if (!(oldPath is not null && _isInScope(oldPath)) && !(newPath is not null && _isInScope(newPath)))
        {
            return;
        }

        if (newPath is not null && oldPath is not null)
        {
            _openFiles[fileObject] = newPath;
        }

        Emit(data, FileActivityKind.Renamed, oldPath ?? newPath!, oldPath is null ? null : newPath);
    }

    private void Emit(TraceEvent data, FileActivityKind kind, string path, string? newPath) =>
        _onEvent(new FileActivityEvent(data.ProcessID, kind, path, newPath, data.TimeStamp.ToUniversalTime()));

    private static ulong Pointer(TraceEvent data, string field) =>
        data.PayloadByName(field) switch
        {
            ulong u => u,
            long l => unchecked((ulong)l),
            uint u => u,
            int i => unchecked((uint)i),
            null => 0,
            var other => Convert.ToUInt64(other, System.Globalization.CultureInfo.InvariantCulture),
        };
}
