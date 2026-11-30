using System.Globalization;
using System.IO.Compression;
using System.Numerics;

namespace CryptoLab4;

internal static class RootArchive
{
    private const int ChunkSize = 1000;
    private static string Entry(int n) => $"roots-{n / ChunkSize:D3}.bin";

    public static (int ModuliWithRoots, long Roots) Write(string path, int limit)
    {
        if (limit is < 2 or > 100_000) throw new ArgumentOutOfRangeException(nameof(limit));
        var temp = Path.GetFullPath(path) + "." + Guid.NewGuid().ToString("N") + ".tmp";
        int withRoots = 0;
        long total = 0;
        try
        {
            using (var zip = ZipFile.Open(temp, ZipArchiveMode.Create))
            {
                using (var meta = new StreamWriter(zip.CreateEntry("limit.txt").Open()))
                    meta.WriteLine(limit.ToString(CultureInfo.InvariantCulture));

                for (int begin = 0; begin <= limit; begin += ChunkSize)
                {
                    var entry = zip.CreateEntry(Entry(begin), CompressionLevel.Optimal);
                    using var writer = new BinaryWriter(entry.Open());
                    for (int n = Math.Max(2, begin); n <= Math.Min(limit, begin + ChunkSize - 1); n++)
                    {
                        var mask = PrimitiveRoots.Mask(n, out var count);
                        int actual = 0;
                        foreach (var b in mask) actual += BitOperations.PopCount((uint)b);
                        if (actual != count) throw new InvalidDataException($"Повтор корня при n={n}.");
                        writer.Write(mask.Length);
                        writer.Write(mask);
                        if (count != 0) withRoots++;
                        total += count;
                    }
                }
            }
            File.Move(temp, path, overwrite: true);
            return (withRoots, total);
        }
        finally { File.Delete(temp); }
    }

    public static byte[] Read(string path, int n)
    {
        using var zip = ZipFile.OpenRead(path);
        using var meta = new StreamReader(RequiredEntry(zip, "limit.txt").Open());
        int limit = int.Parse(meta.ReadToEnd(), CultureInfo.InvariantCulture);
        if (n < 2 || n > limit) throw new ArgumentOutOfRangeException(nameof(n));
        using var reader = new BinaryReader(RequiredEntry(zip, Entry(n)).Open());
        for (int m = Math.Max(2, n / ChunkSize * ChunkSize); ; m++)
        {
            int length = reader.ReadInt32();
            if (length != 0 && length != (m + 7) / 8) throw new InvalidDataException("Длина маски повреждена.");
            var mask = reader.ReadBytes(length);
            if (mask.Length != length) throw new EndOfStreamException();
            if (m == n) return mask;
        }
    }

    private static ZipArchiveEntry RequiredEntry(ZipArchive zip, string name) =>
        zip.GetEntry(name) ?? throw new InvalidDataException($"В архиве отсутствует {name}.");
}
