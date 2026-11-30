using System.Security.Cryptography;

namespace Vault.Crypto;

// Wire format: magic (4), version (1), cipher id (1), salt (16), CBC IV (16),
// padded ciphertext (multiple of 16), HMAC-SHA-256 (32).
public static class FileEnvelope
{
    private const int Block = 16, HeaderSize = 38, TagSize = 32, Chunk = 65536;

    private static (IBlockCipher Cipher, IncrementalHash Mac) Open(byte[] key, byte[] header)
    {
        if (key.Length != 32) throw new InvalidDataException("Файл ключа должен содержать ровно 32 байта.");
        if (!header.AsSpan(0, 4).SequenceEqual("MAI4"u8) || header[4] != 1)
            throw new InvalidDataException("Неизвестный формат контейнера.");
        var salt = header[6..22];
        byte[] enc = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/enc"u8.ToArray());
        byte[] auth = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/mac"u8.ToArray());
        try
        {
            IBlockCipher cipher = (Algorithm)header[5] switch
            {
                Algorithm.RC6 => new RC6(enc),
                Algorithm.Serpent => new Serpent(enc),
                _ => throw new InvalidDataException("Неизвестный алгоритм.")
            };
            var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, auth);
            mac.AppendData(header);
            return (cipher, mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(enc);
            CryptographicOperations.ZeroMemory(auth);
        }
    }

    public static async Task EncryptAsync(Stream input, Stream output, Algorithm algorithm, byte[] key)
    {
        byte[] header = RandomNumberGenerator.GetBytes(HeaderSize);
        "MAI4"u8.CopyTo(header);
        header[4] = 1;
        header[5] = (byte)algorithm;
        var (cipher, tag) = Open(key, header);
        using var mac = tag;
        await output.WriteAsync(header);
        var chain = header[22..];
        var buffer = new byte[Chunk + Block];
        while (true)
        {
            int read = await input.ReadAtLeastAsync(buffer.AsMemory(0, Chunk), Chunk, false);
            int length = read;
            if (read < Chunk)
            {
                int padding = Block - read % Block;
                buffer.AsSpan(read, padding).Fill((byte)padding);
                length += padding;
            }
            for (int i = 0; i < length; i += Block)
            {
                for (int j = 0; j < Block; j++) buffer[i + j] ^= chain[j];
                cipher.EncryptBlock(buffer.AsSpan(i, Block), chain);
                chain.CopyTo(buffer, i);
            }
            mac.AppendData(buffer, 0, length);
            await output.WriteAsync(buffer.AsMemory(0, length));
            if (read < Chunk) break;
        }
        await output.WriteAsync(mac.GetHashAndReset());
    }

    // The caller owns a seekable, private ciphertext snapshot (e.g. a temp file).
    public static async Task DecryptAsync(Stream input, Stream output, byte[] key)
    {
        input.Position = 0;
        long cipherLength = input.Length - HeaderSize - TagSize;
        if (cipherLength < Block || cipherLength % Block != 0)
            throw new InvalidDataException("Неверная длина контейнера.");
        var header = new byte[HeaderSize];
        await input.ReadExactlyAsync(header);
        var (cipher, tag) = Open(key, header);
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

        input.Position = HeaderSize;
        var chain = header[22..];
        var plain = new byte[Block];
        for (long left = cipherLength; left > 0;)
        {
            int count = (int)Math.Min(left, Chunk);
            await input.ReadExactlyAsync(buffer.AsMemory(0, count));
            for (int i = 0; i < count; i += Block)
            {
                cipher.DecryptBlock(buffer.AsSpan(i, Block), plain);
                for (int j = 0; j < Block; j++) plain[j] ^= chain[j];
                buffer.AsSpan(i, Block).CopyTo(chain);
                plain.CopyTo(buffer, i);
            }
            left -= count;
            if (left == 0)
            {
                int pad = buffer[count - 1];
                if (pad is < 1 or > Block || buffer.AsSpan(count - pad, pad).ContainsAnyExcept((byte)pad))
                    throw new InvalidDataException("Ошибка дополнения PKCS#7.");
                count -= pad;
            }
            await output.WriteAsync(buffer.AsMemory(0, count));
        }
    }
}
