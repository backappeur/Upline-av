using Upline.Security.Contracts.Protection;

namespace Upline.Security.Protection.Realtime;

/// <summary>
/// Surveillance récursive d'un dossier (FileSystemWatcher). Les événements de création, de
/// modification et de renommage sont transmis ; les suppressions sont ignorées. Un dossier
/// absent ou inaccessible est signalé tel quel, jamais présenté comme surveillé.
/// </summary>
internal sealed class WatchedRoot : IDisposable
{
    /// <summary>Tampon maximal autorisé par Windows : limite les pertes lors des afflux d'événements.</summary>
    private const int BufferSize = 64 * 1024;

    private readonly FileSystemWatcher? _watcher;
    private readonly Action<string, RealtimeTrigger>? _onEvent;
    private readonly Action<WatchedRoot, Exception>? _onError;

    private WatchedRoot(string path, bool isDefault, FileSystemWatcher? watcher, string? error, Action<string, RealtimeTrigger>? onEvent, Action<WatchedRoot, Exception>? onError)
    {
        Path = path;
        IsDefault = isDefault;
        _watcher = watcher;
        Error = error;
        _onEvent = onEvent;
        _onError = onError;
    }

    public string Path { get; }

    public bool IsDefault { get; }

    public string? Error { get; private set; }

    public bool IsActive => _watcher is not null && Error is null;

    public static WatchedRoot Create(string path, bool isDefault, Action<string, RealtimeTrigger> onEvent, Action<WatchedRoot, Exception> onError)
    {
        if (!Directory.Exists(path))
        {
            return new WatchedRoot(path, isDefault, null, "Dossier introuvable.", null, null);
        }

        FileSystemWatcher? watcher = null;
        try
        {
            watcher = new FileSystemWatcher(path)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = BufferSize,
            };
            var root = new WatchedRoot(path, isDefault, watcher, null, onEvent, onError);
            watcher.Created += root.OnCreated;
            watcher.Changed += root.OnChanged;
            watcher.Renamed += root.OnRenamed;
            watcher.Error += root.OnError;
            watcher.EnableRaisingEvents = true;
            return root;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
        {
            watcher?.Dispose();
            return new WatchedRoot(path, isDefault, null, ex.Message, null, null);
        }
    }

    public void MarkFailed(string error) => Error = error;

    public void Dispose()
    {
        if (_watcher is null)
        {
            return;
        }

        _watcher.EnableRaisingEvents = false;
        _watcher.Created -= OnCreated;
        _watcher.Changed -= OnChanged;
        _watcher.Renamed -= OnRenamed;
        _watcher.Error -= OnError;
        _watcher.Dispose();
    }

    private void OnCreated(object sender, FileSystemEventArgs e) => _onEvent?.Invoke(e.FullPath, RealtimeTrigger.Created);

    private void OnChanged(object sender, FileSystemEventArgs e) => _onEvent?.Invoke(e.FullPath, RealtimeTrigger.Modified);

    private void OnRenamed(object sender, RenamedEventArgs e) => _onEvent?.Invoke(e.FullPath, RealtimeTrigger.Renamed);

    private void OnError(object sender, ErrorEventArgs e) => _onError?.Invoke(this, e.GetException());
}
