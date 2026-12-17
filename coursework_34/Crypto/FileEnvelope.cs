using CryptoLab;
using System.Security.Cryptography;

namespace Vault.Crypto;

public enum FileCipherMode : byte { Cbc = 1, Ctr = 2 }

// Version 2 appends a mode byte to the version 1 header. Both headers are authenticated.
public static class FileEnvelope
{
    private const int Block = Words.BlockSize, LegacyHeaderSize = 38, HeaderSize = 39, TagSize = 32, Chunk = 65536;

    public const int PrefixSize = 5;

    private static int GetHeaderSize(ReadOnlySpan<byte> prefix)
    {
        if (prefix.Length < PrefixSize || !prefix[..4].SequenceEqual("MAI4"u8)) return 0;
        return prefix[4] switch { 1 => LegacyHeaderSize, 2 => HeaderSize, _ => 0 };
    }

    public static bool HasValidLength(ReadOnlySpan<byte> prefix, long length)
    {
        int headerSize = GetHeaderSize(prefix);
        if (headerSize == 0 || length < headerSize + TagSize + Block) return false;
        return (length - headerSize - TagSize) % Block == 0;
    }

    private static (byte[] Encryption, byte[] Authentication) DeriveKeys(byte[] key, byte[] salt)
    {
        byte[] enc = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/enc"u8.ToArray());
        byte[] auth = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/mac"u8.ToArray());
        return (enc, auth);
    }

    private static (SymmetricCipherContext Context, IncrementalHash Mac) Open(byte[] key, byte[] header)
    {
        if (key.Length != 32) throw new InvalidDataException("Файл ключа должен содержать ровно 32 байта.");
        EncryptionMode mode = header.Length == LegacyHeaderSize ? EncryptionMode.Cbc : (FileCipherMode)header[38] switch
        {
            FileCipherMode.Cbc => EncryptionMode.Cbc,
            FileCipherMode.Ctr => EncryptionMode.Ctr,
            _ => throw new InvalidDataException("Неизвестный режим шифрования.")
        };
        var (enc, auth) = DeriveKeys(key, header[6..22]);
        try
        {
            ISymmetricCipher cipher = (Algorithm)header[5] switch
            {
                Algorithm.RC6 => new RC6(),
                Algorithm.Serpent => new Serpent(),
                _ => throw new InvalidDataException("Неизвестный алгоритм.")
            };
            var context = new SymmetricCipherContext(cipher, enc, mode,
                CryptoLab.PaddingMode.Pkcs7, header[22..38]);
            var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, auth);
            mac.AppendData(header);
            return (context, mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(enc);
            CryptographicOperations.ZeroMemory(auth);
        }
    }

    public static async Task EncryptAsync(Stream input, Stream output, Algorithm algorithm, FileCipherMode mode, byte[] key)
    {
        byte[] header = RandomNumberGenerator.GetBytes(HeaderSize);
        "MAI4"u8.CopyTo(header);
        header[4] = 2;
        header[5] = (byte)algorithm;
        header[38] = (byte)mode;
        var (context, tag) = Open(key, header);
        using var mac = tag;
        await output.WriteAsync(header);
        await foreach (var chunk in context.EncryptChunksAsync(input))
        {
            mac.AppendData(chunk);
            await output.WriteAsync(chunk);
        }
        await output.WriteAsync(mac.GetHashAndReset());
    }

    // The caller owns a seekable, private ciphertext snapshot (e.g. a temp file).
    public static async Task DecryptAsync(Stream input, Stream output, byte[] key)
    {
        input.Position = 0;
        var prefix = new byte[PrefixSize];
        if (input.Length < PrefixSize) throw new InvalidDataException("Неверная длина контейнера.");
        await input.ReadExactlyAsync(prefix);
        int headerSize = GetHeaderSize(prefix);
        if (headerSize == 0) throw new InvalidDataException("Неизвестный формат контейнера.");
        if (!HasValidLength(prefix, input.Length)) throw new InvalidDataException("Неверная длина контейнера.");
        long cipherLength = input.Length - headerSize - TagSize;
        var header = new byte[headerSize];
        prefix.CopyTo(header, 0);
        await input.ReadExactlyAsync(header.AsMemory(PrefixSize));
        var (context, tag) = Open(key, header);
        using var mac = tag;
        var buffer = new byte[Chunk];
        for (long left = cipherLength; left > 0;)
        {
            int count = (int)Math.Min(left, Chunk);
            await input.ReadExactlyAsync(buffer.AsMemory(0, count));
            mac.AppendData(buffer, 0, count);
            left -= count;
        }
        var storedTag = new byte[TagSize];
        await input.ReadExactlyAsync(storedTag);
        if (!CryptographicOperations.FixedTimeEquals(storedTag, mac.GetHashAndReset()))
            throw new CryptographicException("Неверный ключ или файл повреждён.");

        input.Position = headerSize;
        await context.DecryptAsync(input, output, cipherLength);
    }
}
