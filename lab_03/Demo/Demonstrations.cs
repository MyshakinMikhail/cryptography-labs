using System.Text;
using CryptoLab;

namespace CryptoLab3.Demo;

internal static class Demonstrations
{
    internal static async Task Run(string outputRoot)
    {
        var field = new GaloisFieldService();
        var moduli = field.IrreducibleModuli();
        Console.WriteLine("\nНеприводимые модули степени 8 (старший бит показан явно)");
        Console.WriteLine(string.Join(" ", moduli.Select(m => $"{0x100 | m:X3}")));
        Console.WriteLine($"0x57 · 0x13 mod 0x11B = 0x{field.Multiply(0x57, 0x13, 0x1b):X2}");
        Console.WriteLine("Разложение x⁴ + x² + 1 в GF(4), где t² = t + 1");
        foreach (var factor in field.Factor(0b10101, 0b111))
        {
            var constant = factor.Coefficients[0] == 2 ? "t" : "t + 1";
            Console.WriteLine($"  (x + {constant}), кратность {factor.Multiplicity}");
        }
        foreach (var operation in new Func<byte>[] { () => field.Multiply(2, 3, 1), () => field.Inverse(2, 1) })
        {
            try { operation(); }
            catch (ArgumentException e) { Console.WriteLine($"Перехвачено исключение: {e.Message}"); }
        }

        // Fixed seed makes demo inputs, keys and IVs reproducible for the lab.
        var random = new Random(34);
        var bytes = Checks.Bytes(random, 37);
        var context = Checks.Context(random, 24, 32, 0x1d, EncryptionMode.Cbc, PaddingMode.Pkcs7);
        var encrypted = await context.EncryptAsync(bytes);
        var restored = await context.DecryptAsync(encrypted);
        Checks.Require(bytes.SequenceEqual(restored), "демонстрация на байтах");
        Console.WriteLine("\nCBC, PKCS#7, блок 192 бита, ключ 256 бит, модуль 0x11D");
        Console.WriteLine($"Вход       {Convert.ToHexString(bytes)}");
        Console.WriteLine($"Шифртекст  {Convert.ToHexString(encrypted)}");
        Console.WriteLine($"Результат  {Convert.ToHexString(restored)}");

        var directory = Path.GetFullPath(Path.Combine(outputRoot, $"CryptoLab3-{Guid.NewGuid():N}"));
        Directory.CreateDirectory(directory);
        (string Name, byte[] Data, EncryptionMode Mode, PaddingMode Padding, int Block, int Key, byte Modulus)[] files =
        [
            ("message.txt", Encoding.UTF8.GetBytes("Лабораторная №3. Шифрование файлов.\n"), EncryptionMode.Cbc, PaddingMode.Pkcs7, 16, 32, 0x1b),
            ("picture.ppm", Picture(), EncryptionMode.Cfb, PaddingMode.AnsiX923, 24, 16, 0x1d),
            ("tone.wav", Tone(), EncryptionMode.Ofb, PaddingMode.Iso10126, 32, 24, 0x2b),
            ("clip.y4m", Video(), EncryptionMode.RandomDelta, PaddingMode.Zeros, 24, 32, 0x1d)
        ];
        foreach (var (name, data, mode, padding, block, key, modulus) in files)
        {
            var path = Path.Combine(directory, name);
            var recovered = Path.Combine(directory, "restored-" + name);
            await File.WriteAllBytesAsync(path, data);
            var fileCipher = Checks.Context(random, block, key, modulus, mode, padding);
            await fileCipher.EncryptAsync(path, path + ".enc");
            await fileCipher.DecryptAsync(path + ".enc", recovered, padding == PaddingMode.Zeros ? data.Length : null);
            var result = await File.ReadAllBytesAsync(recovered);
            Checks.Require(result.SequenceEqual(data), name);
            Console.WriteLine($"OK  {name,-12} {mode}/{padding}, блок {block * 8}, ключ {key * 8}, " +
                $"модуль 0x{0x100 | modulus:X3}, {result.Length} байт восстановлено");
        }
        Console.WriteLine($"Исходники, шифртексты и восстановленные файлы: {directory}");
    }

    private static byte[] Picture()
    {
        using var stream = new MemoryStream();
        stream.Write("P6\n64 64\n255\n"u8);
        for (var y = 0; y < 64; y++)
        for (var x = 0; x < 64; x++)
        {
            stream.WriteByte((byte)(4 * x));
            stream.WriteByte((byte)(4 * y));
            stream.WriteByte((byte)(4 * (x ^ y)));
        }
        return stream.ToArray();
    }

    private static byte[] Tone()
    {
        const int rate = 8000, samples = 4000;
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write("RIFF"u8);
        writer.Write(36 + samples * 2);
        writer.Write("WAVEfmt "u8);
        writer.Write(16);                  // PCM format chunk size
        writer.Write((short)1);            // PCM
        writer.Write((short)1);            // mono
        writer.Write(rate);
        writer.Write(rate * 2);            // bytes per second
        writer.Write((short)2);            // bytes per sample frame
        writer.Write((short)16);           // bits per sample
        writer.Write("data"u8);
        writer.Write(samples * 2);
        for (var i = 0; i < samples; i++)
            writer.Write((short)(9000 * Math.Sin(2 * Math.PI * 440 * i / rate)));
        return stream.ToArray();
    }

    private static byte[] Video()
    {
        const int side = 96;
        using var stream = new MemoryStream();
        stream.Write("YUV4MPEG2 W96 H96 F12:1 Ip A1:1 C420jpeg\n"u8);
        for (var frame = 0; frame < 12; frame++)
        {
            stream.Write("FRAME\n"u8);
            for (var y = 0; y < side; y++)
            for (var x = 0; x < side; x++)
                stream.WriteByte((byte)(16 + (x + y + 8 * frame) % 220));
            for (var i = 0; i < side * side / 2; i++) stream.WriteByte(128);
        }
        return stream.ToArray();
    }
}
