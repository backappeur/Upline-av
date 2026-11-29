using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Signatures;

/// <summary>Socle commun aux deux moteurs alimentés par la base de signatures.</summary>
public abstract class SignatureEngineBase(SignatureStore store, IClock clock) : IDetectionEngine, ISecurityModule
{
    protected SignatureStore Store { get; } = store;

    protected IClock Clock { get; } = clock;

    public abstract string EngineId { get; }

    public string ModuleId => EngineId;

    public Version EngineVersion => SignatureSet.EngineVersion;

    public string Version => EngineVersion.ToString(3);

    public ModuleCategory Category => ModuleCategory.Detection;

    public bool IsRequired => true;

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        Store.EnsureLoaded();
        return Task.CompletedTask;
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var set = Store.EnsureLoaded();
        var health = set is null
            ? new ModuleHealth(ModuleId, Version, ModuleStatus.Faulted, Clock.UtcNow, $"Base de signatures indisponible : {Store.LastError}")
            : new ModuleHealth(ModuleId, Version, ModuleStatus.Healthy, Clock.UtcNow, DescribeHealth(set));
        return Task.FromResult(health);
    }

    async Task<EngineHealth> IDetectionEngine.GetHealthAsync(CancellationToken cancellationToken)
    {
        var health = await GetHealthAsync(cancellationToken).ConfigureAwait(false);
        return new EngineHealth(EngineId, health.Status == ModuleStatus.Healthy, health.Message, health.CheckedAt);
    }

    public abstract Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken);

    protected abstract string DescribeHealth(SignatureSet set);

    protected DetectionResult Unavailable() =>
        new(EngineId, DetectionStatus.Error, 0, ThreatSeverity.Unknown, $"Base de signatures indisponible : {Store.LastError}", Clock.UtcNow);

    protected DetectionResult Detected(SignatureEntry entry, double confidence, string explanation) =>
        new(EngineId, DetectionStatus.Detected, confidence, entry.Severity, explanation, Clock.UtcNow, entry.ThreatName, entry.Category);

    protected DetectionResult Clean(string explanation) =>
        new(EngineId, DetectionStatus.Clean, 0, ThreatSeverity.Unknown, explanation, Clock.UtcNow);
}

/// <summary>
/// Moteur SHA-256 : identifie les fichiers dont l'empreinte exacte figure dans la base.
/// Une empreinte inconnue ne prouve rien : ce moteur seul ne suffit jamais à déclarer un fichier sain.
/// </summary>
public sealed class HashSignatureEngine(SignatureStore store, IClock clock) : SignatureEngineBase(store, clock)
{
    public const string Id = "detection.sha256";

    public override string EngineId => Id;

    public override Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var set = Store.EnsureLoaded();
        if (set is null)
        {
            return Task.FromResult(Unavailable());
        }

        return Task.FromResult(set.TryMatchHash(context.Sha256, out var entry)
            ? Detected(entry, 1.0, $"Empreinte SHA-256 identique à la signature {entry.Id} (base {set.Version}).")
            : Clean($"Empreinte absente des {set.HashCount} empreintes connues (base {set.Version})."));
    }

    protected override string DescribeHealth(SignatureSet set) => $"Base {set.Version} : {set.HashCount} empreinte(s) SHA-256.";
}

/// <summary>Moteur de signatures par motifs d'octets (position fixe ou recherche bornée).</summary>
public sealed class PatternSignatureEngine(SignatureStore store, IClock clock) : SignatureEngineBase(store, clock)
{
    public const string Id = "detection.signatures";
    private const int ChunkSize = 1024 * 1024;

    public override string EngineId => Id;

    public override async Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(content);
        var set = Store.EnsureLoaded();
        if (set is null)
        {
            return Unavailable();
        }

        var applicable = set.Patterns.Where(p => p.Entry.MaxFileSize is null || context.FileSize <= p.Entry.MaxFileSize).ToList();
        if (applicable.Count == 0)
        {
            return Clean($"Aucun motif applicable à ce fichier (base {set.Version}).");
        }

        var limit = Math.Min(context.FileSize, SignatureSet.MaxPatternScanBytes);
        var overlap = applicable.Max(p => p.Length) - 1;
        var buffer = new byte[ChunkSize + overlap];
        long windowStart = 0;
        var carried = 0;

        while (windowStart + carried < limit)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var toRead = (int)Math.Min(ChunkSize, limit - windowStart - carried);
            var read = await ReadFullyAsync(content, buffer.AsMemory(carried, toRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            var length = carried + read;
            var window = buffer.AsSpan(0, length);
            var match = FindMatch(applicable, window, windowStart);
            if (match is not null)
            {
                var where = match.Entry.Offset is { } offset ? $"à la position {offset}" : "dans le contenu";
                return Detected(match.Entry, 0.99, $"Motif de la signature {match.Entry.Id} trouvé {where} (base {set.Version}).");
            }

            // Conserve la fin de la fenêtre pour ne pas manquer un motif à cheval sur deux blocs.
            carried = Math.Min(overlap, length);
            window[(length - carried)..].CopyTo(buffer);
            windowStart += length - carried;
        }

        var scanned = limit < context.FileSize ? $"les {SignatureSet.MaxPatternScanBytes / (1024 * 1024)} premiers Mo" : "l'intégralité du fichier";
        return Clean($"Aucun des {applicable.Count} motifs trouvé dans {scanned} (base {set.Version}).");
    }

    protected override string DescribeHealth(SignatureSet set) => $"Base {set.Version} : {set.Patterns.Count} motif(s).";

    private static CompiledPattern? FindMatch(List<CompiledPattern> patterns, ReadOnlySpan<byte> window, long windowStart)
    {
        foreach (var pattern in patterns)
        {
            if (pattern.Entry.Offset is { } offset)
            {
                var relative = offset - windowStart;
                if (relative >= 0 && relative <= int.MaxValue && pattern.MatchesAt(window, (int)relative))
                {
                    return pattern;
                }

                continue;
            }

            var prefixLength = 0;
            while (prefixLength < pattern.Length && pattern.Mask[prefixLength])
            {
                prefixLength++;
            }

            var prefix = pattern.Bytes.AsSpan(0, prefixLength);
            var position = 0;
            while (position <= window.Length - pattern.Length)
            {
                var found = window[position..].IndexOf(prefix);
                if (found < 0)
                {
                    break;
                }

                if (pattern.MatchesAt(window, position + found))
                {
                    return pattern;
                }

                position += found + 1;
            }
        }

        return null;
    }

    private static async Task<int> ReadFullyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[total..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }
}
