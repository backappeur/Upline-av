using System.Net;
using Upline.Security.Contracts.Updates;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Updates.Core;

/// <summary>Erreur d'accès à la source de mise à jour (introuvable, injoignable, trop volumineux).</summary>
public sealed class UpdateFeedException : Exception
{
    public UpdateFeedException()
        : base("Source de mise à jour inaccessible.")
    {
    }

    public UpdateFeedException(string message)
        : base(message)
    {
    }

    public UpdateFeedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Source de mise à jour en lecture seule. Elle ne fournit que des octets : toute la confiance
/// vient de la vérification (signature, SHA-256), jamais de la source elle-même.
/// </summary>
public interface IUpdateFeed
{
    string Description { get; }

    Task<byte[]> ReadAsync(string fileName, long maxBytes, CancellationToken cancellationToken);
}

public interface IUpdateFeedFactory
{
    IUpdateFeed Create(string source);
}

public sealed class UpdateFeedFactory(HttpClient? http = null) : IUpdateFeedFactory
{
    public IUpdateFeed Create(string source) => UpdateSourceKind.Of(source) switch
    {
        UpdateSourceKind.Folder => new FolderUpdateFeed(source),
        UpdateSourceKind.Https => new HttpsUpdateFeed(new Uri(source, UriKind.Absolute), http ?? SharedClient.Value),
        UpdateSourceKind.None => throw new UpdateFeedException("Aucune source de mise à jour configurée."),
        _ => throw new UpdateFeedException("Source de mise à jour invalide."),
    };

    private static readonly Lazy<HttpClient> SharedClient = new(() =>
    {
#pragma warning disable CA2000 // Le gestionnaire appartient au client partagé, qui vit autant que le service.
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        };
#pragma warning restore CA2000
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("UPLINE-SECURITY-Updater/" + Common.ProductInfo.Version.ToString(3));
        return client;
    });
}

/// <summary>Noms acceptés dans une source : le manifeste, un paquet ou sa signature détachée.</summary>
public static class FeedNames
{
    public static bool IsAllowed(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
        {
            return false;
        }

        var name = fileName.EndsWith(SignedPackageExtensions.Signature, StringComparison.Ordinal)
            ? fileName[..^SignedPackageExtensions.Signature.Length]
            : fileName;
        return name == UpdateManifest.FileName || ManifestVerifier.IsSafeFileName(name);
    }
}

/// <summary>Dossier local ou partage réseau (mise à jour hors ligne).</summary>
public sealed class FolderUpdateFeed(string directory) : IUpdateFeed
{
    public string Description => directory;

    public async Task<byte[]> ReadAsync(string fileName, long maxBytes, CancellationToken cancellationToken)
    {
        if (!FeedNames.IsAllowed(fileName))
        {
            throw new UpdateFeedException($"Nom de fichier refusé : {fileName}.");
        }

        var root = Path.GetFullPath(directory);
        var path = Path.GetFullPath(Path.Combine(root, fileName));
        if (!string.Equals(Path.GetDirectoryName(path), root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
        {
            throw new UpdateFeedException($"Nom de fichier refusé : {fileName}.");
        }

        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                throw new UpdateFeedException($"Fichier absent de la source : {fileName}.");
            }

            if (info.Length > maxBytes)
            {
                throw new UpdateFeedException($"Fichier trop volumineux dans la source : {fileName} ({info.Length} octets, {maxBytes} maximum).");
            }

            return await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UpdateFeedException($"Lecture impossible dans la source ({fileName}) : {ex.Message}", ex);
        }
    }
}

/// <summary>Serveur HTTPS (jamais HTTP en clair ; redirections refusées ; taille bornée).</summary>
public sealed class HttpsUpdateFeed(Uri baseUri, HttpClient http) : IUpdateFeed
{
    public string Description => baseUri.GetLeftPart(UriPartial.Path);

    public async Task<byte[]> ReadAsync(string fileName, long maxBytes, CancellationToken cancellationToken)
    {
        if (!FeedNames.IsAllowed(fileName))
        {
            throw new UpdateFeedException($"Nom de fichier refusé : {fileName}.");
        }

        var root = baseUri.AbsoluteUri.EndsWith('/') ? baseUri : new Uri(baseUri.AbsoluteUri + "/");
        var uri = new Uri(root, Uri.EscapeDataString(fileName));
        try
        {
            using var response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new UpdateFeedException($"Réponse {(int)response.StatusCode} du serveur pour {fileName}.");
            }

            if (response.Content.Headers.ContentLength is { } length && length > maxBytes)
            {
                throw new UpdateFeedException($"Fichier trop volumineux sur le serveur : {fileName}.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var memory = new MemoryStream();
            var buffer = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (memory.Length + read > maxBytes)
                {
                    throw new UpdateFeedException($"Fichier trop volumineux sur le serveur : {fileName}.");
                }

                memory.Write(buffer, 0, read);
            }

            return memory.ToArray();
        }
        catch (HttpRequestException ex)
        {
            throw new UpdateFeedException($"Serveur de mise à jour injoignable : {ex.Message}", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UpdateFeedException("Délai dépassé en contactant le serveur de mise à jour.", ex);
        }
    }
}
