using System.Globalization;
using System.Text;
using Upline.Security.Common;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;
using Upline.Security.Detection.Signatures;
using Upline.Security.Detection.Yara;

namespace Upline.Security.Updates.Core;

/// <summary>Contenu que le pipeline sait mettre à jour (V2.1 : base de signatures et règles YARA).</summary>
public interface IUpdatableContent
{
    UpdateType Type { get; }

    string FileName { get; }

    string ContentDirectory { get; }

    string? CurrentVersion { get; }

    Version EngineVersion { get; }

    /// <summary>Raison pour laquelle ce contenu ne peut pas être mis à jour sur ce poste, sinon null.</summary>
    string? Unavailability { get; }

    /// <summary>Analyse (ou compile) le contenu candidat sans rien changer à l'état actif.</summary>
    PreparedContent Prepare(byte[] content);
}

/// <summary>Contenu candidat prêt à être activé, avec retour arrière vers l'état précédent.</summary>
public abstract class PreparedContent
{
    public abstract string Version { get; }

    public abstract void Activate();

    public abstract void Revert();

    /// <summary>Libère un candidat jamais activé (ressources natives éventuelles).</summary>
    public virtual void Discard()
    {
    }

    /// <summary>Vérification de santé après activation : null si tout va bien, sinon la raison de l'échec.</summary>
    public abstract Task<string?> VerifyHealthAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Échantillons d'autocontrôle analysés en mémoire uniquement (jamais écrits sur disque) :
/// le fichier de test EICAR, reconstruit à partir de la signature intégrée au produit, doit
/// toujours être détecté ; un contenu banal ne doit jamais l'être.
/// </summary>
public static class SelfTestSamples
{
    private static readonly Lazy<byte[]> EicarBytes = new(BuildEicar);

    public static ReadOnlyMemory<byte> Eicar => EicarBytes.Value;

    public static ReadOnlyMemory<byte> Clean { get; } = Encoding.UTF8.GetBytes("UPLINE SECURITY : échantillon de contrôle sain, sans contenu actif.\r\n");

    public static ScanContext Context(string name, ReadOnlyMemory<byte> data, DateTime now) =>
        new(Guid.NewGuid(), "selftest://" + name, Sha256FileHasher.Compute(data.Span), data.Length, now);

    private static byte[] BuildEicar()
    {
        var (content, _) = SignatureStore.ReadBundled();
        var set = SignatureStore.Parse(content);
        var entry = set.Document.Signatures.FirstOrDefault(s => s.Category == ThreatCategory.TestFile && s.Kind == SignatureKind.Pattern && s.Offset == 0 && s.Pattern is not null)
            ?? throw new InvalidDataException("Signature de test EICAR absente de la base intégrée.");
        return entry.Pattern!.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(b => byte.Parse(b, NumberStyles.HexNumber, CultureInfo.InvariantCulture))
            .ToArray();
    }

    /// <summary>Analyse un échantillon avec un moteur et retourne son statut.</summary>
    public static async Task<DetectionStatus> AnalyzeAsync(IDetectionEngine engine, string name, ReadOnlyMemory<byte> data, IClock clock, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(clock);
        using var stream = new MemoryStream(data.ToArray(), writable: false);
        var result = await engine.AnalyzeAsync(Context(name, data, clock.UtcNow), stream, cancellationToken).ConfigureAwait(false);
        return result.Status;
    }
}

/// <summary>Mise à jour de la base de signatures (moteurs SHA-256 et motifs).</summary>
public sealed class SignatureContentUpdater(SignatureStore store, HashSignatureEngine hash, PatternSignatureEngine pattern, IClock clock) : IUpdatableContent
{
    public UpdateType Type => UpdateType.Signatures;

    public string FileName => SignatureStore.FileName;

    public string ContentDirectory => store.ContentDirectory;

    public string? CurrentVersion => store.EnsureLoaded()?.Version;

    public Version EngineVersion => SignatureSet.EngineVersion;

    public string? Unavailability => null;

    private SignatureStore Store => store;

    private HashSignatureEngine Hash => hash;

    private PatternSignatureEngine Pattern => pattern;

    private IClock Clock => clock;

    public PreparedContent Prepare(byte[] content) => new Prepared(this, SignatureStore.Parse(content));

    private sealed class Prepared(SignatureContentUpdater owner, SignatureSet candidate) : PreparedContent
    {
        private SignatureSet? _previous;

        public override string Version => candidate.Version;

        public override void Activate() => _previous = owner.Store.Activate(candidate);

        public override void Revert()
        {
            if (_previous is not null)
            {
                owner.Store.Activate(_previous);
            }
        }

        public override async Task<string?> VerifyHealthAsync(CancellationToken cancellationToken)
        {
            foreach (IDetectionEngine engine in new SignatureEngineBase[] { owner.Hash, owner.Pattern })
            {
                var health = await engine.GetHealthAsync(cancellationToken).ConfigureAwait(false);
                if (!health.IsOperational)
                {
                    return $"Moteur {engine.EngineId} non opérationnel : {health.Message}";
                }
            }

            var eicarHash = await SelfTestSamples.AnalyzeAsync(owner.Hash, "eicar", SelfTestSamples.Eicar, owner.Clock, cancellationToken).ConfigureAwait(false);
            var eicarPattern = await SelfTestSamples.AnalyzeAsync(owner.Pattern, "eicar", SelfTestSamples.Eicar, owner.Clock, cancellationToken).ConfigureAwait(false);
            if (eicarHash != DetectionStatus.Detected && eicarPattern != DetectionStatus.Detected)
            {
                return "Autocontrôle échoué : le fichier de test EICAR n'est plus détecté par la nouvelle base.";
            }

            var cleanHash = await SelfTestSamples.AnalyzeAsync(owner.Hash, "clean", SelfTestSamples.Clean, owner.Clock, cancellationToken).ConfigureAwait(false);
            var cleanPattern = await SelfTestSamples.AnalyzeAsync(owner.Pattern, "clean", SelfTestSamples.Clean, owner.Clock, cancellationToken).ConfigureAwait(false);
            return cleanHash == DetectionStatus.Detected || cleanPattern == DetectionStatus.Detected
                ? "Autocontrôle échoué : la nouvelle base détecte un échantillon sain (faux positif)."
                : null;
        }
    }
}

/// <summary>Mise à jour des règles YARA (compilées par libyara avant toute activation).</summary>
public sealed class YaraContentUpdater(YaraEngine yara, IClock clock) : IUpdatableContent
{
    public UpdateType Type => UpdateType.YaraRules;

    public string FileName => YaraEngine.FileName;

    public string ContentDirectory => yara.ContentDirectory;

    public string? CurrentVersion => yara.IsLibraryAvailable ? yara.RulesVersion : null;

    public Version EngineVersion => yara.EngineVersion;

    public string? Unavailability => yara.IsLibraryAvailable ? null : $"Moteur YARA indisponible sur ce poste : {yara.LastError}";

    private YaraEngine Yara => yara;

    private IClock Clock => clock;

    public PreparedContent Prepare(byte[] content)
    {
        var version = YaraEngine.ReadVersion(content);
        var rules = yara.Compile(content, out _);
        return new Prepared(this, new YaraRulesSnapshot(rules, version, Sha256FileHasher.Compute(content)));
    }

    private sealed class Prepared(YaraContentUpdater owner, YaraRulesSnapshot candidate) : PreparedContent
    {
        private YaraRulesSnapshot? _previous;

        public override string Version => candidate.Version!;

        private bool _activated;

        public override void Activate()
        {
            _previous = owner.Yara.Activate(candidate);
            _activated = true;
        }

        public override void Discard()
        {
            if (!_activated)
            {
                candidate.Rules?.Dispose();
            }
        }

        public override void Revert()
        {
            if (_previous is not null)
            {
                owner.Yara.Activate(_previous);
            }
        }

        public override async Task<string?> VerifyHealthAsync(CancellationToken cancellationToken)
        {
            var health = await ((IDetectionEngine)owner.Yara).GetHealthAsync(cancellationToken).ConfigureAwait(false);
            if (!health.IsOperational)
            {
                return $"Moteur YARA non opérationnel : {health.Message}";
            }

            if (await SelfTestSamples.AnalyzeAsync(owner.Yara, "eicar", SelfTestSamples.Eicar, owner.Clock, cancellationToken).ConfigureAwait(false) != DetectionStatus.Detected)
            {
                return "Autocontrôle échoué : le fichier de test EICAR n'est plus détecté par les nouvelles règles.";
            }

            return await SelfTestSamples.AnalyzeAsync(owner.Yara, "clean", SelfTestSamples.Clean, owner.Clock, cancellationToken).ConfigureAwait(false) == DetectionStatus.Detected
                ? "Autocontrôle échoué : les nouvelles règles détectent un échantillon sain (faux positif)."
                : null;
        }
    }
}
