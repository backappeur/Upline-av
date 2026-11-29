using System.Buffers;
using System.Security.Cryptography;
using Upline.Security.Common;

namespace Upline.Security.Cryptography;

/// <summary>
/// Calcul SHA-256 en flux : la mémoire utilisée est constante (tampon de 128 Kio),
/// quelle que soit la taille du fichier.
/// </summary>
public static class Sha256FileHasher
{
    private const int BufferSize = 128 * 1024;

    public static async Task<string> ComputeAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(0, BufferSize), cancellationToken).ConfigureAwait(false)) > 0)
            {
                hash.AppendData(buffer, 0, read);
            }

            return Sha256Hash.FromBytes(hash.GetHashAndReset());
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Ouvre le fichier en lecture partagée (n'empêche pas les autres processus d'y accéder).</summary>
    public static async Task<string> ComputeFileAsync(string path, CancellationToken cancellationToken)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.ReadWrite | FileShare.Delete,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            BufferSize = 0,
        };
        await using var stream = new FileStream(path, options);
        return await ComputeAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    public static string Compute(ReadOnlySpan<byte> data) => Sha256Hash.FromBytes(SHA256.HashData(data));

    /// <summary>Comparaison en temps constant de deux empreintes hexadécimales.</summary>
    public static bool HashesEqual(string left, string right)
    {
        if (!Sha256Hash.TryNormalize(left, out var a) || !Sha256Hash.TryNormalize(right, out var b))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(a), Convert.FromHexString(b));
    }
}
