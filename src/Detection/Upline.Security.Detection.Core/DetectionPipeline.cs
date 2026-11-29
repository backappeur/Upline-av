using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;
using Upline.Security.Detection.Signatures;
using Upline.Security.Detection.Yara;

namespace Upline.Security.Detection.Core;

/// <summary>
/// Moteur central : calcule l'empreinte, interroge chaque moteur indépendamment (avec délai
/// maximal), puis confie la corrélation au moteur de scoring. Le fichier est ouvert en
/// lecture seule et n'est jamais modifié.
/// </summary>
public sealed partial class DetectionPipeline(
    IEnumerable<IDetectionEngine> engines,
    IDetectionScorer scorer,
    IKnownGoodProvider knownGood,
    SignatureStore signatures,
    YaraEngine yara,
    IClock clock,
    ILogger<DetectionPipeline> logger) : IFileAnalyzer, IDetectionContentProvider, ISecurityModule
{
    public const string Id = "detection.core";
    private const int MaxCacheEntries = 50_000;

    private readonly List<IDetectionEngine> _engines = engines.OrderByDescending(e => e.IsRequired).ThenBy(e => e.EngineId, StringComparer.Ordinal).ToList();
    private readonly ConcurrentDictionary<string, FileVerdict> _cache = new(StringComparer.Ordinal);

    public string ModuleId => Id;

    public string Version => "2.0.0";

    public ModuleCategory Category => ModuleCategory.Detection;

    public IReadOnlyList<IDetectionEngine> Engines => _engines;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var missing = new List<string>();
        foreach (var required in _engines.Where(e => e.IsRequired))
        {
            var health = await required.GetHealthAsync(cancellationToken).ConfigureAwait(false);
            if (!health.IsOperational)
            {
                missing.Add($"{required.EngineId} : {health.Message}");
            }
        }

        if (!_engines.Any(e => e.IsRequired))
        {
            missing.Add("aucun moteur requis enregistré");
        }

        return missing.Count == 0
            ? new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, $"{_engines.Count} moteur(s) branché(s), dont {_engines.Count(e => e.IsRequired)} requis.")
            : new ModuleHealth(Id, Version, ModuleStatus.Faulted, clock.UtcNow, "Moteurs requis indisponibles : " + string.Join(" | ", missing));
    }

    public DetectionContentInfo GetContentInfo()
    {
        var set = signatures.EnsureLoaded();
        return new DetectionContentInfo(set?.Version, set?.Count ?? 0, set?.Document.PublishedAt, yara.RulesVersion, yara.RuleCount, set?.Sha256, yara.RulesSha256);
    }

    public async Task<FileVerdict> AnalyzeFileAsync(Guid scanId, string filePath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        var started = clock.UtcNow;
        FileInfo info;
        try
        {
            info = new FileInfo(filePath);
            if (!info.Exists)
            {
                return Failure(filePath, null, 0, "Fichier introuvable.", started);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Failure(filePath, null, 0, DetectionLimits.Describe(ex), started);
        }

        var cacheKey = CacheKey(info);
        if (cacheKey is not null && _cache.TryGetValue(cacheKey, out var cached))
        {
            return cached with { FromCache = true };
        }

        FileStream stream;
        try
        {
            stream = new FileStream(filePath, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.SequentialScan | FileOptions.Asynchronous,
                BufferSize = 64 * 1024,
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Failure(filePath, null, info.Length, DetectionLimits.Describe(ex), started);
        }

        await using (stream.ConfigureAwait(false))
        {
            string sha256;
            try
            {
                sha256 = await Sha256FileHasher.ComputeAsync(stream, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Failure(filePath, null, info.Length, DetectionLimits.Describe(ex), started);
            }

            var size = stream.Length;
            var context = new ScanContext(scanId, filePath, sha256, size, started);
            var results = new List<EngineVerdict>(_engines.Count);
            foreach (var engine in _engines)
            {
                cancellationToken.ThrowIfCancellationRequested();
                results.Add(new EngineVerdict(engine.EngineId, engine.EngineVersion.ToString(3), engine.IsRequired, await RunEngineAsync(engine, context, stream, cancellationToken).ConfigureAwait(false)));
            }

            var reason = knownGood.IsKnownGood(sha256, out var why) ? why : null;
            var verdict = scorer.Score(filePath, sha256, size, results, reason, clock.UtcNow);

            // Mise en cache uniquement lorsque c'est sûr : verdict Clean complet, tous moteurs terminés,
            // clé liée au contenu (taille, date, empreinte) et aux versions des bases.
            if (cacheKey is not null && verdict.Status == DetectionStatus.Clean && results.All(r => r.Result.Status == DetectionStatus.Clean))
            {
                if (_cache.Count >= MaxCacheEntries)
                {
                    _cache.Clear();
                }

                _cache[cacheKey] = verdict;
            }

            return verdict;
        }
    }

    public void ClearCache() => _cache.Clear();

    private async Task<DetectionResult> RunEngineAsync(IDetectionEngine engine, ScanContext context, Stream stream, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(DetectionLimits.EngineTimeout);
        try
        {
            stream.Seek(0, SeekOrigin.Begin);
            return await engine.AnalyzeAsync(context, stream, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new DetectionResult(engine.EngineId, DetectionStatus.Error, 0, ThreatSeverity.Unknown, $"Délai dépassé ({DetectionLimits.EngineTimeout.TotalSeconds:0} s).", clock.UtcNow);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogEngineFailed(logger, engine.EngineId, context.FilePath, ex);
            return new DetectionResult(engine.EngineId, DetectionStatus.Error, 0, ThreatSeverity.Unknown, DetectionLimits.Describe(ex), clock.UtcNow);
        }
    }

    private string? CacheKey(FileInfo info)
    {
        var set = signatures.Current;
        if (set is null)
        {
            return null;
        }

        return string.Join('|', info.FullName, info.Length, info.LastWriteTimeUtc.Ticks, set.Sha256, yara.RulesVersion ?? "-");
    }

    private static FileVerdict Failure(string path, string? sha256, long size, string reason, DateTime started) =>
        new(path, sha256, size, DetectionStatus.Error, null, ThreatCategory.Unknown, ThreatSeverity.Unknown, 0, [reason], [], started);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Le moteur {EngineId} a échoué sur {Path}")]
    private static partial void LogEngineFailed(ILogger logger, string engineId, string path, Exception exception);
}
