using System.Buffers.Binary;
using System.Text;

namespace Upline.Security.Detection.Heuristics;

/// <summary>Section d'un exécutable PE, telle que déclarée dans ses en-têtes.</summary>
public sealed record PeSection(string Name, uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, uint Characteristics, double? Entropy)
{
    public const uint Executable = 0x20000000;
    public const uint Writable = 0x80000000;
    public const uint Code = 0x00000020;

    public bool IsExecutable => (Characteristics & (Executable | Code)) != 0;

    public bool IsWritable => (Characteristics & Writable) != 0;
}

public sealed record PeInfo(bool Is64Bit, bool IsDll, uint EntryPoint, int ImportDirectorySize, IReadOnlyList<PeSection> Sections, long DeclaredEnd);

/// <summary>
/// Lecture défensive des en-têtes PE : chaque champ est borné, un fichier malformé renvoie null
/// ou des valeurs plafonnées, jamais une exception non maîtrisée.
/// </summary>
public static class PeAnalyzer
{
    public static bool LooksLikePe(ReadOnlySpan<byte> data) =>
        data.Length >= 0x40 && data[0] == (byte)'M' && data[1] == (byte)'Z' && TryGetPeOffset(data, out _);

    public static PeInfo? TryParse(ReadOnlySpan<byte> data)
    {
        if (!TryGetPeOffset(data, out var pe) || pe + 24 > data.Length)
        {
            return null;
        }

        var fileHeader = pe + 4;
        var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(data[(fileHeader + 2)..]);
        var optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(data[(fileHeader + 16)..]);
        var characteristics = BinaryPrimitives.ReadUInt16LittleEndian(data[(fileHeader + 18)..]);
        var optional = fileHeader + 20;
        if (optional + Math.Max((int)optionalSize, 2) > data.Length || optionalSize < 2)
        {
            return null;
        }

        var magic = BinaryPrimitives.ReadUInt16LittleEndian(data[optional..]);
        var is64 = magic == 0x20B;
        if (magic is not (0x10B or 0x20B))
        {
            return null;
        }

        var entryPoint = optional + 20 <= data.Length ? BinaryPrimitives.ReadUInt32LittleEndian(data[(optional + 16)..]) : 0u;
        var dataDirectories = optional + (is64 ? 112 : 96);
        var importSize = 0;
        if (dataDirectories + 16 <= optional + optionalSize && dataDirectories + 16 <= data.Length)
        {
            importSize = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(data[(dataDirectories + 12)..]), int.MaxValue);
        }

        var sections = new List<PeSection>();
        var table = optional + optionalSize;
        long declaredEnd = 0;
        for (var i = 0; i < Math.Min((int)sectionCount, 96); i++)
        {
            var s = table + (i * 40);
            if (s + 40 > data.Length)
            {
                break;
            }

            var name = Encoding.ASCII.GetString(data.Slice(s, 8)).TrimEnd('\0');
            var virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(data[(s + 8)..]);
            var virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(data[(s + 12)..]);
            var rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data[(s + 16)..]);
            var rawOffset = BinaryPrimitives.ReadUInt32LittleEndian(data[(s + 20)..]);
            var flags = BinaryPrimitives.ReadUInt32LittleEndian(data[(s + 36)..]);
            double? entropy = null;
            if (rawSize > 0 && rawOffset < data.Length)
            {
                var length = (int)Math.Min(rawSize, (uint)(data.Length - (int)rawOffset));
                if (length >= 256)
                {
                    entropy = Entropy(data.Slice((int)rawOffset, length));
                }
            }

            declaredEnd = Math.Max(declaredEnd, (long)rawOffset + rawSize);
            sections.Add(new PeSection(name, virtualAddress, virtualSize, rawOffset, rawSize, flags, entropy));
        }

        return new PeInfo(is64, (characteristics & 0x2000) != 0, entryPoint, importSize, sections, declaredEnd);
    }

    /// <summary>Entropie de Shannon en bits par octet (0 à 8).</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        foreach (var count in counts)
        {
            if (count == 0)
            {
                continue;
            }

            var p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    private static bool TryGetPeOffset(ReadOnlySpan<byte> data, out int offset)
    {
        offset = 0;
        if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z')
        {
            return false;
        }

        var value = BinaryPrimitives.ReadInt32LittleEndian(data[0x3C..]);
        if (value <= 0 || value > data.Length - 4 || value > 16 * 1024 * 1024)
        {
            return false;
        }

        offset = value;
        return data[value] == (byte)'P' && data[value + 1] == (byte)'E' && data[value + 2] == 0 && data[value + 3] == 0;
    }
}
