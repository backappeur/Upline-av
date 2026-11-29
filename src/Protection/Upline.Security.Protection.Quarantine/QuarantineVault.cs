using System.Buffers.Binary;
using System.Security.Cryptography;
using Upline.Security.Common;

namespace Upline.Security.Protection.Quarantine;

/// <summary>
/// Coffre de quarantaine : chaque fichier isolé est chiffré (AES-256-GCM, par blocs authentifiés)
/// pour qu'il ne puisse être ni exécuté ni ouvert par erreur, et pour détecter toute altération.
/// Format : en-tête « UPLQ » | version | nonce de base | taille de bloc | taille d'origine,
/// puis pour chaque bloc : étiquette GCM (16 o) | données chiffrées. Les données associées
/// incluent l'en-tête, l'index du bloc et un indicateur de dernier bloc (pas de troncature ni
/// de permutation possible).
/// </summary>
public sealed class QuarantineVault
{
    public const int ChunkSize = 1024 * 1024;
    private const int HeaderSize = 4 + 1 + 12 + 4 + 8;
    private const int TagSize = 16;
    private static readonly byte[] Magic = "UPLQ"u8.ToArray();

    private readonly string _directory;
    private readonly byte[] _key;

    public QuarantineVault(string directory, string keyFile)
    {
        _directory = Guard.NotNullOrWhiteSpace(directory);
        Directory.CreateDirectory(directory);
        _key = LoadOrCreateKey(keyFile);
    }

    public string PathOf(string storedFileName)
    {
        if (string.IsNullOrWhiteSpace(storedFileName) || storedFileName.Contains('\\', StringComparison.Ordinal) || storedFileName.Contains(Path.DirectorySeparatorChar, StringComparison.Ordinal) || storedFileName.Contains(Path.AltDirectorySeparatorChar, StringComparison.Ordinal) || storedFileName.Contains("..", StringComparison.Ordinal))
        {
            throw new UplineValidationException("Nom de fichier de quarantaine invalide.");
        }

        return Path.Combine(_directory, storedFileName);
    }

    /// <summary>Chiffre le flux dans le coffre et renvoie le SHA-256 du contenu d'origine.</summary>
    public async Task<(string StoredFileName, string Sha256, long Length)> StoreAsync(Stream source, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        var storedName = Guid.CreateVersion7().ToString("N") + ".uplq";
        var target = PathOf(storedName);
        var header = new byte[HeaderSize];
        Magic.CopyTo(header, 0);
        header[4] = 1;
        RandomNumberGenerator.Fill(header.AsSpan(5, 12));
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(17), ChunkSize);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(21), source.Length);

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var aes = new AesGcm(_key, TagSize);
        var plain = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[TagSize];
        long total = 0;
        try
        {
            await using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous);
            await output.WriteAsync(header, cancellationToken).ConfigureAwait(false);
            var index = 0L;
            while (true)
            {
                var read = await ReadChunkAsync(source, plain, cancellationToken).ConfigureAwait(false);
                total += read;
                var isLast = total >= source.Length || read < ChunkSize;
                sha.AppendData(plain, 0, read);
                aes.Encrypt(Nonce(header, index), plain.AsSpan(0, read), cipher.AsSpan(0, read), tag, Aad(header, index, isLast));
                await output.WriteAsync(tag, cancellationToken).ConfigureAwait(false);
                await output.WriteAsync(cipher.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                index++;
                if (isLast)
                {
                    break;
                }
            }

            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            TryDelete(target);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        return (storedName, Sha256Hash.FromBytes(sha.GetHashAndReset()), total);
    }

    /// <summary>Déchiffre vers <paramref name="destination"/> en vérifiant chaque bloc ; renvoie le SHA-256 obtenu.</summary>
    public async Task<string> ExtractAsync(string storedFileName, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        await using var input = new FileStream(PathOf(storedFileName), FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        var header = new byte[HeaderSize];
        await input.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        if (!header.AsSpan(0, 4).SequenceEqual(Magic) || header[4] != 1 || BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(17)) != ChunkSize)
        {
            throw new InvalidDataException("En-tête de quarantaine invalide.");
        }

        var length = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(21));
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var aes = new AesGcm(_key, TagSize);
        var tag = new byte[TagSize];
        var cipher = new byte[ChunkSize];
        var plain = new byte[ChunkSize];
        long remaining = length;
        var index = 0L;
        try
        {
            do
            {
                var size = (int)Math.Min(ChunkSize, remaining);
                await input.ReadExactlyAsync(tag, cancellationToken).ConfigureAwait(false);
                await input.ReadExactlyAsync(cipher.AsMemory(0, size), cancellationToken).ConfigureAwait(false);
                remaining -= size;
                aes.Decrypt(Nonce(header, index), cipher.AsSpan(0, size), tag, plain.AsSpan(0, size), Aad(header, index, remaining == 0));
                sha.AppendData(plain, 0, size);
                await destination.WriteAsync(plain.AsMemory(0, size), cancellationToken).ConfigureAwait(false);
                index++;
            }
            while (remaining > 0);

            if (input.Position != input.Length)
            {
                throw new InvalidDataException("Données inattendues après le dernier bloc.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        return Sha256Hash.FromBytes(sha.GetHashAndReset());
    }

    public void Delete(string storedFileName) => File.Delete(PathOf(storedFileName));

    public bool Exists(string storedFileName) => File.Exists(PathOf(storedFileName));

    private static byte[] Nonce(byte[] header, long index)
    {
        var nonce = header.AsSpan(5, 12).ToArray();
        var counter = BinaryPrimitives.ReadInt64LittleEndian(nonce.AsSpan(4)) ^ index;
        BinaryPrimitives.WriteInt64LittleEndian(nonce.AsSpan(4), counter);
        return nonce;
    }

    private static byte[] Aad(byte[] header, long index, bool isLast)
    {
        var aad = new byte[HeaderSize + 9];
        header.CopyTo(aad, 0);
        BinaryPrimitives.WriteInt64LittleEndian(aad.AsSpan(HeaderSize), index);
        aad[^1] = isLast ? (byte)1 : (byte)0;
        return aad;
    }

    private static async Task<int> ReadChunkAsync(Stream source, byte[] buffer, CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await source.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static byte[] LoadOrCreateKey(string keyFile)
    {
        if (File.Exists(keyFile))
        {
            var existing = File.ReadAllBytes(keyFile);
            if (existing.Length != 32)
            {
                throw new InvalidDataException("Clé de quarantaine corrompue.");
            }

            return existing;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(keyFile)!);
        var key = RandomNumberGenerator.GetBytes(32);
        using (var stream = new FileStream(keyFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            stream.Write(key);
        }

        return key;
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
