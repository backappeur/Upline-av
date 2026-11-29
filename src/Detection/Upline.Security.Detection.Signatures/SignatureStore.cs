using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Signatures;

/// <summary>
/// Base de signatures active. Chargée uniquement depuis un contenu signé par un éditeur de
/// confiance ; remplacée de façon atomique (les analyses en cours gardent leur instance).
/// </summary>
public sealed partial class SignatureStore(DetectionPaths paths, ILogger<SignatureStore> logger, TrustedKeyRing? keys = null) : IKnownGoodProvider
{
    public const string FileName = "upline-core.sigdb.json";

    private readonly Lock _gate = new();
    private volatile SignatureSet? _current;

    public SignatureSet? Current => _current;

    /// <summary>Clés de confiance utilisées pour vérifier la base (clés intégrées par défaut).</summary>
    public TrustedKeyRing Keys { get; } = keys ?? TrustedPublisherKeys.Ring;

    public string ContentDirectory => paths.SignaturesDirectory;

    /// <summary>
    /// Active une base déjà vérifiée (mise à jour ou retour arrière), de façon atomique : les
    /// analyses en cours terminent avec l'instance qu'elles ont déjà lue. Retourne la base précédente.
    /// </summary>
    public SignatureSet? Activate(SignatureSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        lock (_gate)
        {
            var previous = _current;
            _current = set;
            Origin = ContentOrigin.Installed;
            LastError = null;
            LogActivated(logger, set.Version, set.Count);
            return previous;
        }
    }

    public string? LastError { get; private set; }

    public string? LastWarning { get; private set; }

    public ContentOrigin? Origin { get; private set; }

    /// <summary>Charge la base si ce n'est pas déjà fait. Ne lève jamais : l'erreur est exposée par <see cref="LastError"/>.</summary>
    public SignatureSet? EnsureLoaded()
    {
        if (_current is not null)
        {
            return _current;
        }

        lock (_gate)
        {
            if (_current is not null)
            {
                return _current;
            }

            try
            {
                var (content, signature) = ReadBundled();
                var loaded = SignedContentLoader.Load(paths.SignaturesDirectory, FileName, content, signature, ReadVersion, Keys);
                var set = Parse(loaded.Content);
                LastWarning = loaded.Warning;
                Origin = loaded.Origin;
                LastError = null;
                _current = set;
                if (loaded.Warning is not null)
                {
                    LogWarning(logger, loaded.Warning);
                }

                LogLoaded(logger, set.Version, set.Count, loaded.Origin, loaded.KeyId);
                return set;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or FormatException or JsonException or CryptographicException)
            {
                LastError = ex.Message;
                LogLoadFailed(logger, ex);
                return null;
            }
        }
    }

    public bool IsKnownGood(string sha256, out string reason)
    {
        var set = _current;
        if (set is not null && set.IsKnownGood(sha256, out reason))
        {
            return true;
        }

        reason = string.Empty;
        return false;
    }

    public static SignatureSet Parse(byte[] content)
    {
        var document = JsonSerializer.Deserialize<SignatureDatabaseDocument>(content, SignatureDatabaseDocument.JsonOptions)
            ?? throw new FormatException("Base de signatures vide.");
        return SignatureSet.Build(document, Sha256Hash.FromBytes(SHA256.HashData(content)));
    }

    public static (byte[] Content, byte[] Signature) ReadBundled()
    {
        var assembly = typeof(SignatureStore).Assembly;
        return (ReadResource(assembly, FileName), ReadResource(assembly, FileName + SignedContentLoader.SignatureExtension));
    }

    private static string ReadVersion(byte[] content) => Parse(content).Version;

    private static byte[] ReadResource(Assembly assembly, string name)
    {
        using var stream = assembly.GetManifestResourceStream(name)
            ?? throw new InvalidDataException($"Ressource intégrée introuvable : {name}.");
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Base de signatures {Version} chargée ({Count} signatures, origine {Origin}, clé {KeyId})")]
    private static partial void LogLoaded(ILogger logger, string version, int count, ContentOrigin origin, string keyId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Base de signatures {Version} activée ({Count} signatures)")]
    private static partial void LogActivated(ILogger logger, string version, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Message}")]
    private static partial void LogWarning(ILogger logger, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Chargement de la base de signatures impossible")]
    private static partial void LogLoadFailed(ILogger logger, Exception exception);
}
