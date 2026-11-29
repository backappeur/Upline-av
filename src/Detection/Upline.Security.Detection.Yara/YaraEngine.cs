using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Yara;

/// <summary>
/// Moteur YARA : règles signées par UPLINE DIGITAL, compilées par libyara, exécutées en mémoire
/// avec une taille et une durée maximales. Moteur complémentaire (non requis) : son absence
/// n'empêche pas les autres moteurs de conclure, mais elle est affichée telle quelle.
/// </summary>
public sealed partial class YaraEngine(DetectionPaths paths, IClock clock, ILogger<YaraEngine> logger) : IDetectionEngine, ISecurityModule, IDisposable
{
    public const string Id = "detection.yara";
    public const string FileName = "upline-core.yar";
    public const int MaxScanBytes = 64 * 1024 * 1024;
    public const int TimeoutSeconds = 20;

    private static readonly Regex VersionHeader = new(@"^//\s*upline-rules-version:\s*(?<v>[0-9.]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private readonly SemaphoreSlim _concurrency = new(16, 16);
    private readonly Lock _gate = new();
    private CompiledYaraRules? _rules;
    private bool _initialized;

    public string EngineId => Id;

    public string ModuleId => Id;

    public Version EngineVersion { get; } = new(2, 0, 0);

    public string Version => EngineVersion.ToString(3);

    public ModuleCategory Category => ModuleCategory.Detection;

    public bool IsRequired => false;

    public string? RulesVersion { get; private set; }

    public int RuleCount => _rules?.RuleCount ?? 0;

    public string? RulesSha256 { get; private set; }

    public string? LastError { get; private set; }

    public bool IsLibraryMissing { get; private set; }

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        EnsureInitialized();
        return Task.CompletedTask;
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        EnsureInitialized();
        var (status, message) = _rules is not null
            ? (ModuleStatus.Healthy, $"Règles {RulesVersion} : {RuleCount} règle(s), libyara 4.1.1.")
            : IsLibraryMissing
                ? (ModuleStatus.Unavailable, $"Moteur YARA indisponible sur ce poste : {LastError}")
                : (ModuleStatus.Faulted, $"Règles YARA non chargées : {LastError}");
        return Task.FromResult(new ModuleHealth(Id, Version, status, clock.UtcNow, message));
    }

    async Task<EngineHealth> IDetectionEngine.GetHealthAsync(CancellationToken cancellationToken)
    {
        var health = await GetHealthAsync(cancellationToken).ConfigureAwait(false);
        return new EngineHealth(Id, health.Status == ModuleStatus.Healthy, health.Message, health.CheckedAt);
    }

    public async Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(content);
        EnsureInitialized();
        var rules = _rules;
        if (rules is null)
        {
            return Result(DetectionStatus.Inconclusive, $"Moteur YARA indisponible : {LastError}");
        }

        if (context.FileSize > MaxScanBytes)
        {
            return Result(DetectionStatus.Inconclusive, $"Fichier trop volumineux pour YARA (limite {MaxScanBytes / (1024 * 1024)} Mo).");
        }

        var length = (int)context.FileSize;
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(length, 1));
        await _concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var read = 0;
            while (read < length)
            {
                var n = await content.ReadAsync(buffer.AsMemory(read, length - read), cancellationToken).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }

            var matches = rules.Scan(buffer.AsSpan(0, read), TimeoutSeconds);
            if (matches.Count == 0)
            {
                return Result(DetectionStatus.Clean, $"Aucune des {rules.RuleCount} règles YARA ne correspond (règles {RulesVersion}).");
            }

            var best = matches.OrderBy(m => m.IsSuspiciousOnly).ThenByDescending(m => m.Severity).ThenByDescending(m => m.Confidence).First();
            var names = string.Join(", ", matches.Select(m => m.RuleName));
            return best.IsSuspiciousOnly
                ? new DetectionResult(Id, DetectionStatus.Suspicious, best.Confidence, best.Severity, $"Règle(s) YARA indicative(s) : {names}.", clock.UtcNow, best.ThreatName, best.Category)
                : new DetectionResult(Id, DetectionStatus.Detected, Math.Max(best.Confidence, 0.9), best.Severity, $"Règle(s) YARA : {names} (règles {RulesVersion}).", clock.UtcNow, best.ThreatName, best.Category);
        }
        catch (InvalidOperationException ex)
        {
            return Result(DetectionStatus.Error, ex.Message);
        }
        finally
        {
            _concurrency.Release();
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>Valide la syntaxe d'un jeu de règles sans l'activer (outil de vérification).</summary>
    public static IReadOnlyList<string> Validate(string source)
    {
        using var rules = CompiledYaraRules.Compile(source, out var warnings);
        return warnings;
    }

    public static (byte[] Content, byte[] Signature) ReadBundled()
    {
        var assembly = typeof(YaraEngine).Assembly;
        return (Read(assembly, FileName), Read(assembly, FileName + SignedContentLoader.SignatureExtension));

        static byte[] Read(System.Reflection.Assembly assembly, string name)
        {
            using var stream = assembly.GetManifestResourceStream(name) ?? throw new InvalidDataException($"Ressource intégrée introuvable : {name}.");
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            return memory.ToArray();
        }
    }

    public static string ReadVersion(byte[] content)
    {
        var match = VersionHeader.Match(Encoding.UTF8.GetString(content));
        return match.Success ? match.Groups["v"].Value : throw new FormatException("En-tête « upline-rules-version » absent des règles YARA.");
    }

    public void Dispose()
    {
        _rules?.Dispose();
        _concurrency.Dispose();
    }

    private void EnsureInitialized()
    {
        lock (_gate)
        {
            if (_initialized)
            {
                return;
            }

            _initialized = true;
            if (!YaraNative.TryLoad(out var error))
            {
                IsLibraryMissing = true;
                LastError = error;
                LogUnavailable(logger, error ?? "?");
                return;
            }

            try
            {
                var code = YaraNative.yr_initialize();
                if (code != YaraNative.ErrorSuccess)
                {
                    throw new InvalidOperationException($"yr_initialize a échoué (code {code}).");
                }

                var (bundled, signature) = ReadBundled();
                var loaded = SignedContentLoader.Load(paths.SignaturesDirectory, FileName, bundled, signature, ReadVersion);
                _rules = CompiledYaraRules.Compile(Encoding.UTF8.GetString(loaded.Content), out var warnings);
                RulesVersion = loaded.Version;
                RulesSha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(loaded.Content));
                foreach (var warning in warnings)
                {
                    LogCompilerWarning(logger, warning);
                }

                LogLoaded(logger, loaded.Version, _rules.RuleCount, loaded.Origin);
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException or InvalidDataException or IOException or UnauthorizedAccessException or EntryPointNotFoundException)
            {
                LastError = ex.Message;
                LogLoadFailed(logger, ex);
            }
        }
    }

    private DetectionResult Result(DetectionStatus status, string explanation) =>
        new(Id, status, 0, ThreatSeverity.Unknown, explanation, clock.UtcNow);

    [LoggerMessage(Level = LogLevel.Information, Message = "Règles YARA {Version} chargées ({Count} règles, origine {Origin})")]
    private static partial void LogLoaded(ILogger logger, string version, int count, ContentOrigin origin);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Moteur YARA indisponible : {Reason}")]
    private static partial void LogUnavailable(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Avertissement de compilation YARA : {Message}")]
    private static partial void LogCompilerWarning(ILogger logger, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Chargement des règles YARA impossible")]
    private static partial void LogLoadFailed(ILogger logger, Exception exception);
}
