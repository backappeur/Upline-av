using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Protection.Ransomware;
using Upline.Security.Protection.Ransomware.Windows;

namespace Upline.Security.Tests.Unit;

public sealed class RansomwareContentTests
{
    [Fact]
    public void Intact_formats_are_plain_and_destroyed_formats_are_encrypted()
    {
        var pdf = Encoding.ASCII.GetBytes("%PDF-1.7\n").Concat(RandomNumberGenerator.GetBytes(4000)).ToArray();
        Assert.Equal(ContentState.Plain, ContentInspector.Classify(".pdf", pdf).State);
        Assert.Equal(ContentState.Encrypted, ContentInspector.Classify(".pdf", RandomNumberGenerator.GetBytes(4000)).State);
        Assert.Equal(ContentState.Encrypted, ContentInspector.Classify(".docx", RandomNumberGenerator.GetBytes(4000)).State);
    }

    [Fact]
    public void Text_turned_into_random_bytes_is_encrypted()
    {
        var text = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Compte rendu de réunion, budget 2026.\n", 200)));
        Assert.Equal(ContentState.Plain, ContentInspector.Classify(".txt", text).State);
        Assert.Equal(ContentState.Encrypted, ContentInspector.Classify(".txt", RandomNumberGenerator.GetBytes(8000)).State);
    }

    [Fact]
    public void Unknown_extension_needs_near_maximal_entropy_and_small_samples_are_inconclusive()
    {
        Assert.Equal(ContentState.Encrypted, ContentInspector.Classify(".locked", RandomNumberGenerator.GetBytes(16000)).State);
        Assert.Equal(ContentState.Plain, ContentInspector.Classify(".dat", new byte[16000]).State);
        Assert.Equal(ContentState.Unknown, ContentInspector.Classify(".pdf", RandomNumberGenerator.GetBytes(100)).State);
        Assert.InRange(ContentInspector.Entropy(RandomNumberGenerator.GetBytes(65536)), 7.9, 8.0);
        Assert.Equal(0, ContentInspector.Entropy(new byte[1000]));
    }
}

public sealed class RansomwareAnalyzerTests
{
    private static readonly DateTime T0 = new(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc);
    private static readonly ContentVerdict Encrypted = new(ContentState.Encrypted, 7.99, "test");
    private static readonly ContentVerdict Plain = new(ContentState.Plain, 4.2, "test");

    private static string Doc(int i) => Path.Combine(Path.GetTempPath(), "protege", $"document-{i}.docx");

    private static RansomwareBehaviorAnalyzer Create(RansomwareSensitivity sensitivity = RansomwareSensitivity.Balanced, Func<string, bool>? decoy = null) =>
        new(RansomwareThresholds.For(sensitivity), decoy ?? (_ => false));

    [Fact]
    public void Mass_encryption_is_detected_once_the_threshold_is_reached()
    {
        var analyzer = Create();
        RansomwareDetection? detection = null;
        for (var i = 0; i < 8; i++)
        {
            Assert.Null(detection);
            detection = analyzer.Observe(new FileActivityEvent(42, FileActivityKind.Written, Doc(i), null, T0.AddMilliseconds(i * 50)), Encrypted);
        }

        Assert.NotNull(detection);
        Assert.Equal(42, detection.ProcessId);
        Assert.Equal(8, detection.FilesAffected);
        Assert.Contains(RansomwareIndicator.EncryptedContent, detection.Indicators);

        // Déjà signalé : pas de second incident pour le même processus.
        Assert.Null(analyzer.Observe(new FileActivityEvent(42, FileActivityKind.Written, Doc(99), null, T0.AddSeconds(1)), Encrypted));
    }

    [Fact]
    public void Normal_editing_and_mass_deletion_never_trigger()
    {
        var analyzer = Create(RansomwareSensitivity.Aggressive);
        for (var i = 0; i < 200; i++)
        {
            Assert.Null(analyzer.Observe(new FileActivityEvent(7, FileActivityKind.Written, Doc(i), null, T0.AddMilliseconds(i)), Plain));
            Assert.Null(analyzer.Observe(new FileActivityEvent(8, FileActivityKind.Deleted, Doc(i), null, T0.AddMilliseconds(i))));
        }
    }

    [Fact]
    public void Activity_spread_over_time_leaves_the_window()
    {
        var analyzer = Create();
        for (var i = 0; i < 30; i++)
        {
            Assert.Null(analyzer.Observe(new FileActivityEvent(5, FileActivityKind.Written, Doc(i), null, T0.AddMinutes(i)), Encrypted));
        }
    }

    [Fact]
    public void Extension_changes_with_deletes_are_detected()
    {
        var analyzer = Create();
        RansomwareDetection? detection = null;
        for (var i = 0; i < 10 && detection is null; i++)
        {
            detection = analyzer.Observe(new FileActivityEvent(9, FileActivityKind.Renamed, Doc(i), Doc(i) + ".k3y", T0.AddMilliseconds(i)), Encrypted);
        }

        Assert.NotNull(detection);
        Assert.Contains(RansomwareIndicator.ExtensionChanged, detection.Indicators);
    }

    [Fact]
    public void Touching_a_decoy_is_immediate()
    {
        var decoy = Path.Combine(Path.GetTempPath(), "protege", DecoyFiles.FileNames[0]);
        var analyzer = Create(RansomwareSensitivity.Permissive, p => p == decoy);
        var detection = analyzer.Observe(new FileActivityEvent(11, FileActivityKind.Written, decoy, null, T0));
        Assert.NotNull(detection);
        Assert.Equal([RansomwareIndicator.DecoyTouched], detection.Indicators);
    }

    [Theory]
    [InlineData("rapport.docx", "rapport.docx.locked", true)]
    [InlineData("photo.jpg", "photo.jpg.WNCRY", true)]
    [InlineData("rapport.docx", "~WRL0001.tmp", false)]
    [InlineData("rapport.docx", "rapport.bak", false)]
    [InlineData("photo.jpeg", "photo.jpg", false)]
    [InlineData("notes.txt", "notes.md", false)]
    [InlineData("archive", "archive.zip", false)]
    public void Suspicious_renames(string from, string to, bool expected) =>
        Assert.Equal(expected, RansomwareBehaviorAnalyzer.IsSuspiciousRename(Path.Combine("x", from), Path.Combine("x", to)));

    [Theory]
    [InlineData("HOW_TO_DECRYPT_FILES.txt", true)]
    [InlineData("README-RECOVER.html", true)]
    [InlineData("COMMENT_DECHIFFRER.txt", true)]
    [InlineData("readme.txt", false)]
    [InlineData("rapport-annuel.txt", false)]
    public void Ransom_notes(string name, bool expected) =>
        Assert.Equal(expected, RansomwareBehaviorAnalyzer.IsRansomNote(Path.Combine("x", name)));

    [Fact]
    public void Device_paths_are_translated_to_drive_letters()
    {
        var mapper = new DevicePathMapper(() => [("C:", @"\Device\HarddiskVolume3"), ("D:", @"\Device\HarddiskVolume12")]);
        mapper.Reload();
        Assert.Equal(@"C:\Users\Alice\Documents\a.docx", mapper.ToWin32(@"\Device\HarddiskVolume3\Users\Alice\Documents\a.docx"));
        Assert.Equal(@"D:\Data\b.pdf", mapper.ToWin32(@"\Device\HarddiskVolume12\Data\b.pdf"));
        Assert.Null(mapper.ToWin32(@"\Device\HarddiskVolume1\x.txt"));
        Assert.Equal(@"\\srv\partage\c.xlsx", mapper.ToWin32(@"\Device\Mup\srv\partage\c.xlsx"));
        Assert.Equal(@"C:\x.txt", mapper.ToWin32(@"\??\C:\x.txt"));
    }
}

public sealed class RansomwareSettingsTests
{
    private static string Abs(string name) => OperatingSystem.IsWindows() ? $@"C:\Users\Alice\{name}" : $"/home/alice/{name}";

    [Fact]
    public void Valid_settings_pass_and_are_normalized()
    {
        var settings = new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [Abs("Documents"), Abs("Documents") + Path.DirectorySeparatorChar], [Abs("outil.exe")], true);
        Assert.Empty(settings.Validate());
        Assert.Single(settings.Normalize().ProtectedFolders);
    }

    [Fact]
    public void Invalid_settings_are_refused()
    {
        var root = OperatingSystem.IsWindows() ? @"C:\" : "/";
        Assert.NotEmpty(new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [], [], true).Validate());
        Assert.NotEmpty(new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, ["relatif"], [], true).Validate());
        Assert.NotEmpty(new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [root], [], true).Validate());
        Assert.NotEmpty(new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [Abs("Documents")], [Abs("script.ps1")], true).Validate());
        Assert.NotEmpty(new RansomwareSettingsDto(true, (RansomwareAction)9, RansomwareSensitivity.Balanced, [Abs("Documents")], [], true).Validate());
        Assert.Empty(new RansomwareSettingsDto(false, RansomwareAction.AlertOnly, RansomwareSensitivity.Aggressive, [], [], false).Validate());
    }

    [Fact]
    public void Setting_values_are_validated()
    {
        Assert.Null(Agent.Configuration.SettingKeys.PathList($"[\"{Abs("Documents").Replace("\\", "\\\\", StringComparison.Ordinal)}\"]", 4));
        Assert.NotNull(Agent.Configuration.SettingKeys.PathList("[\"relatif\"]", 4));
        Assert.NotNull(Agent.Configuration.SettingKeys.PathList("pas du json", 4));
        Assert.NotNull(Agent.Configuration.SettingKeys.Definitions[Agent.Configuration.SettingKeys.RansomwareAction].Validate("Explode"));
        Assert.Null(Agent.Configuration.SettingKeys.Definitions[Agent.Configuration.SettingKeys.RansomwareAction].Validate("AlertOnly"));
    }
}

/// <summary>Bouclier complet (hors ETW) : la source d'événements et le contrôle des processus sont simulés.</summary>
public sealed class RansomwareShieldServiceTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "upline-tests", "rw-" + Guid.NewGuid().ToString("N"));
    private readonly string _folder;
    private readonly FakeSource _source = new();
    private readonly FakeProcesses _processes = new();
    private readonly FakeStore _store = new();
    private readonly FakeSink _sink = new();

    public RansomwareShieldServiceTests()
    {
        _folder = Path.Combine(_root, "Documents");
        Directory.CreateDirectory(_folder);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private RansomwareShieldService Create() =>
        new(_source, _processes, _store, _sink, [], new RansomwareEnvironment([Path.Combine(_root, "data")], "test", () => [_folder]), SystemClock.Instance, NullLogger<RansomwareShieldService>.Instance);

    [Fact]
    public async Task Defaults_protect_suggested_folders_with_decoys_and_report_healthy_monitoring()
    {
        await using var shield = Create();
        await shield.InitializeAsync(CancellationToken.None);

        var health = await shield.GetHealthAsync(CancellationToken.None);
        Assert.Equal(ModuleStatus.Healthy, health.Status);
        Assert.True(_source.IsRunning);
        Assert.True(_source.InScope(Path.Combine(_folder, "a.docx")));
        Assert.False(_source.InScope(Path.Combine(_root, "ailleurs.docx")));
        Assert.All(DecoyFiles.FileNames, n => Assert.True(File.Exists(Path.Combine(_folder, n))));

        var overview = await shield.GetOverviewAsync(CancellationToken.None);
        Assert.True(overview.MonitoringActive);
        Assert.Equal(2, overview.Statistics.DecoysInPlace);
        Assert.Equal([_folder], overview.Settings.ProtectedFolders);
    }

    [Fact]
    public async Task Mass_encryption_stops_the_process_and_records_an_incident()
    {
        await using var shield = Create();
        await shield.InitializeAsync(CancellationToken.None);
        _processes.Known[777] = new ProcessIdentity(777, "chiffreur", Path.Combine(_root, "chiffreur.exe"));

        for (var i = 0; i < 12; i++)
        {
            var path = Path.Combine(_folder, $"facture-{i}.pdf");
            await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(20_000));
            _source.Raise(new FileActivityEvent(777, FileActivityKind.Written, path, null, DateTime.UtcNow));
        }

        var incident = await _sink.WaitAsync();

        // Événements encore en file après l'arrêt : aucun second incident pour ce processus.
        for (var i = 0; i < 12; i++)
        {
            _source.Raise(new FileActivityEvent(777, FileActivityKind.Written, Path.Combine(_folder, $"facture-{i}.pdf"), null, DateTime.UtcNow));
        }

        await Task.Delay(1500);
        Assert.Single(_sink.Incidents);
        Assert.Equal("chiffreur", incident.ProcessName);
        Assert.Equal(777, incident.ProcessId);
        Assert.True(incident.ProcessStopped);
        Assert.Contains(777, _processes.Suspended);
        Assert.Contains(777, _processes.Terminated);
        Assert.Equal(RansomwareAction.Block, incident.Action);
        Assert.True(incident.FilesAffected >= 8);
    }

    [Fact]
    public async Task Alert_only_mode_and_trusted_applications_never_stop_processes()
    {
        await using var shield = Create();
        await shield.InitializeAsync(CancellationToken.None);
        var trustedExe = Path.Combine(_root, "sauvegarde.exe");
        await shield.ConfigureAsync(new RansomwareSettingsDto(true, RansomwareAction.AlertOnly, RansomwareSensitivity.Aggressive, [_folder], [trustedExe], false), "TEST\\admin", CancellationToken.None);
        Assert.Equal("TEST\\admin", _store.SavedBy);
        Assert.All(DecoyFiles.FileNames, n => Assert.False(File.Exists(Path.Combine(_folder, n))));

        _processes.Known[100] = new ProcessIdentity(100, "sauvegarde", trustedExe);
        _processes.Known[200] = new ProcessIdentity(200, "inconnu", Path.Combine(_root, "inconnu.exe"));
        for (var i = 0; i < 6; i++)
        {
            var path = Path.Combine(_folder, $"photo-{i}.jpg");
            await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(20_000));
            _source.Raise(new FileActivityEvent(100, FileActivityKind.Written, path, null, DateTime.UtcNow));
            _source.Raise(new FileActivityEvent(200, FileActivityKind.Written, path, null, DateTime.UtcNow));
        }

        var incident = await _sink.WaitAsync();
        Assert.Equal(200, incident.ProcessId);
        Assert.False(incident.ProcessStopped);
        Assert.Equal(RansomwareAction.AlertOnly, incident.Action);
        Assert.Empty(_processes.Terminated);
        await Task.Delay(500);
        Assert.DoesNotContain(_sink.Incidents, i => i.ProcessId == 100);
    }

    [Fact]
    public async Task Decoy_tampering_triggers_immediately_and_disable_removes_decoys()
    {
        await using var shield = Create();
        await shield.InitializeAsync(CancellationToken.None);
        _source.Raise(new FileActivityEvent(31337, FileActivityKind.Deleted, Path.Combine(_folder, DecoyFiles.FileNames[0]), null, DateTime.UtcNow));
        var incident = await _sink.WaitAsync();
        Assert.Contains(RansomwareIndicator.DecoyTouched, incident.Indicators);
        Assert.Contains(31337, _processes.Terminated);

        await shield.ConfigureAsync(new RansomwareSettingsDto(false, RansomwareAction.Block, RansomwareSensitivity.Balanced, [_folder], [], true), "TEST\\admin", CancellationToken.None);
        Assert.False(_source.IsRunning);
        Assert.Equal(ModuleStatus.Degraded, (await shield.GetHealthAsync(CancellationToken.None)).Status);
        Assert.All(DecoyFiles.FileNames, n => Assert.False(File.Exists(Path.Combine(_folder, n))));
    }

    [Fact]
    public async Task Product_data_folders_cannot_be_protected_and_unsupported_platform_is_reported()
    {
        await using var shield = Create();
        await Assert.ThrowsAsync<UplineValidationException>(() => shield.ConfigureAsync(
            new RansomwareSettingsDto(true, RansomwareAction.Block, RansomwareSensitivity.Balanced, [_root], [], false), "TEST\\admin", CancellationToken.None));

        _source.Supported = false;
        await using var unsupported = Create();
        await unsupported.InitializeAsync(CancellationToken.None);
        Assert.Equal(ModuleStatus.Unavailable, (await unsupported.GetHealthAsync(CancellationToken.None)).Status);
        Assert.False((await unsupported.GetOverviewAsync(CancellationToken.None)).MonitoringActive);
    }

    private sealed class FakeSource : IFileActivitySource
    {
        private Func<string, bool> _scope = _ => false;
        private Action<FileActivityEvent>? _sink;

        public bool Supported { get; set; } = true;

        public bool IsSupported => Supported;

        public bool IsRunning { get; private set; }

        public long LostEvents => 0;

        public bool InScope(string path) => _scope(path);

        public void Raise(FileActivityEvent activity)
        {
            if (IsRunning && _scope(activity.Path))
            {
                _sink?.Invoke(activity);
            }
        }

        public void Start(Func<string, bool> isInScope, Action<FileActivityEvent> onEvent)
        {
            _scope = isInScope;
            _sink = onEvent;
            IsRunning = true;
        }

        public void Stop() => IsRunning = false;

        public void Dispose() => Stop();
    }

    private sealed class FakeProcesses : IProcessController
    {
        public Dictionary<int, ProcessIdentity> Known { get; } = [];

        public List<int> Suspended { get; } = [];

        public List<int> Terminated { get; } = [];

        public ProcessIdentity? Describe(int processId) => Known.GetValueOrDefault(processId);

        public bool Suspend(int processId)
        {
            Suspended.Add(processId);
            return true;
        }

        public bool Terminate(int processId)
        {
            Terminated.Add(processId);
            return true;
        }
    }

    private sealed class FakeStore : IRansomwareSettingsStore
    {
        private RansomwareSettingsDto? _settings;

        public string? SavedBy { get; private set; }

        public Task<RansomwareSettingsDto?> GetAsync(CancellationToken cancellationToken) => Task.FromResult(_settings);

        public Task SaveAsync(RansomwareSettingsDto settings, string changedBy, CancellationToken cancellationToken)
        {
            _settings = settings;
            SavedBy = changedBy;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeSink : IRansomwareIncidentSink
    {
        private readonly TaskCompletionSource<RansomwareIncidentDto> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public List<RansomwareIncidentDto> Incidents { get; } = [];

        public Task<RansomwareIncidentDto> WaitAsync() => _first.Task.WaitAsync(TimeSpan.FromSeconds(10));

        public Task RecordAsync(RansomwareIncidentDto incident, string? executableSha256, Guid? quarantineItemId, CancellationToken cancellationToken)
        {
            lock (Incidents)
            {
                Incidents.Add(incident);
            }

            _first.TrySetResult(incident);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<RansomwareIncidentDto>> ListAsync(int max, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<RansomwareIncidentDto>>(Incidents.ToList());
    }
}
