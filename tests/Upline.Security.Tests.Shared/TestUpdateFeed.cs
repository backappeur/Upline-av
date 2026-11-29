using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Signatures;
using Upline.Security.Detection.Yara;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Tests.Shared;

/// <summary>
/// Source de mise à jour de test : un dossier contenant un manifeste et des paquets signés par
/// une clé éphémère, ajoutée à un trousseau de test (jamais au produit).
/// </summary>
public sealed class TestUpdateFeed : IDisposable
{
    public const string TestKeyId = "upline-test-ephemeral";

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<UpdateManifestEntry> _entries = [];

    public TestUpdateFeed()
    {
        Directory = TestSamples.CreateTempDirectory();
        Keys = TrustedPublisherKeys.Ring.With(TestKeyId, _key.ExportSubjectPublicKeyInfo());
    }

    public string Directory { get; }

    public TrustedKeyRing Keys { get; }

    public DateTime ExpiresAt { get; set; } = DateTime.UtcNow.AddDays(30);

    /// <summary>Base de signatures intégrée, avec une nouvelle version (et éventuellement modifiée).</summary>
    public static byte[] Signatures(string version, Action<JsonObject>? edit = null)
    {
        var (content, _) = SignatureStore.ReadBundled();
        var document = JsonNode.Parse(content)!.AsObject();
        document["version"] = version;
        edit?.Invoke(document);
        return Encoding.UTF8.GetBytes(document.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    /// <summary>Base sans aucune signature EICAR : valide et signée, mais doit échouer à l'autocontrôle.</summary>
    public static byte[] SignaturesWithoutEicar(string version) =>
        Signatures(version, d => d["signatures"] = new JsonArray());

    public static byte[] YaraRules(string version, string? extraRule = null)
    {
        var (content, _) = YaraEngine.ReadBundled();
        var text = Regex.Replace(Encoding.UTF8.GetString(content), @"upline-rules-version:\s*[0-9.]+", "upline-rules-version: " + version);
        return Encoding.UTF8.GetBytes(text + (extraRule ?? string.Empty));
    }

    /// <summary>Ajoute un paquet signé. <paramref name="tamper"/> modifie le contenu après signature.</summary>
    public UpdateManifestEntry Add(
        UpdateType type,
        string version,
        byte[] content,
        string? file = null,
        string? minAgentVersion = null,
        bool tamper = false,
        string? overrideSha256 = null,
        ECDsa? signWith = null)
    {
        file ??= $"{type.ToString().ToLowerInvariant()}-{version}.bin";
        var signature = SignedPackageVerifier.Sign(content, signWith ?? _key, TestKeyId).ToJson();
        var written = tamper ? content.Concat("\n// altéré"u8.ToArray()).ToArray() : content;
        File.WriteAllBytes(Path.Combine(Directory, file), written);
        File.WriteAllBytes(Path.Combine(Directory, file + ".sig"), signature);
        var entry = new UpdateManifestEntry
        {
            Id = $"{type}-{version}".ToLowerInvariant(),
            Type = type,
            Version = version,
            File = file,
            Sha256 = overrideSha256 ?? Sha256FileHasher.Compute(written),
            Size = written.Length,
            PublishedAt = DateTime.UtcNow.AddMinutes(-5),
            MinAgentVersion = minAgentVersion,
            MinEngineVersion = "2.0.0",
        };
        _entries.Add(entry);
        return entry;
    }

    /// <summary>Écrit et signe le manifeste (par défaut avec la clé de test).</summary>
    public void Publish(ECDsa? signWith = null)
    {
        var manifest = new UpdateManifest
        {
            Format = UpdateManifest.CurrentFormat,
            Publisher = "UPLINE DIGITAL (tests)",
            PublishedAt = DateTime.UtcNow.AddMinutes(-5),
            ExpiresAt = ExpiresAt,
            Packages = _entries.ToList(),
        };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(manifest, UpdateManifest.JsonOptions);
        File.WriteAllBytes(Path.Combine(Directory, UpdateManifest.FileName), bytes);
        File.WriteAllBytes(Path.Combine(Directory, UpdateManifest.SignatureFileName), SignedPackageVerifier.Sign(bytes, signWith ?? _key, TestKeyId).ToJson());
    }

    public void Dispose()
    {
        _key.Dispose();
        try
        {
            System.IO.Directory.Delete(Directory, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
