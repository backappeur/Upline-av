using System.Buffers;
using System.Buffers.Binary;
using System.Text.Json;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Agent.Communication.Framing;

/// <summary>Violation du protocole : la connexion doit être fermée.</summary>
public sealed class PipeProtocolException : Exception
{
    public PipeProtocolException()
    {
    }

    public PipeProtocolException(string message)
        : base(message)
    {
    }

    public PipeProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Trames : en-tête Int32 little-endian (taille) puis JSON UTF-8.</summary>
public static class PipeFraming
{
    public static async Task WriteAsync(Stream stream, PipeMessage message, CancellationToken cancellationToken)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, PipeProtocol.JsonOptions);
        if (payload.Length > PipeProtocol.MaxFrameBytes)
        {
            throw new PipeProtocolException("Message trop volumineux.");
        }

        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame, 4);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lit un message. Retourne null si le pair a fermé la connexion proprement.</summary>
    public static async Task<PipeMessage?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        if (!await ReadExactAsync(stream, header, allowEof: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > PipeProtocol.MaxFrameBytes)
        {
            throw new PipeProtocolException($"Taille de trame invalide : {length}.");
        }

        var buffer = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            if (!await ReadExactAsync(stream, buffer.AsMemory(0, length), allowEof: false, cancellationToken).ConfigureAwait(false))
            {
                throw new PipeProtocolException("Trame tronquée.");
            }

            try
            {
                return JsonSerializer.Deserialize<PipeMessage>(buffer.AsSpan(0, length), PipeProtocol.JsonOptions)
                       ?? throw new PipeProtocolException("Message vide.");
            }
            catch (JsonException ex)
            {
                throw new PipeProtocolException("JSON invalide.", ex);
            }
            catch (NotSupportedException ex)
            {
                throw new PipeProtocolException("Type de message inconnu.", ex);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> buffer, bool allowEof, CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[total..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (allowEof && total == 0)
                {
                    return false;
                }

                throw new PipeProtocolException("Connexion interrompue au milieu d'une trame.");
            }

            total += read;
        }

        return true;
    }
}
