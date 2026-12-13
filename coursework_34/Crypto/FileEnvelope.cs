using CryptoLab;
using System.Security.Cryptography;

namespace Vault.Crypto;

// Wire format: magic (4), version (1), cipher id (1), salt (16), CBC IV (16),
// padded ciphertext (multiple of 16), HMAC-SHA-256 (32).
public static class FileEnvelope
{
    private const int Block = Words.BlockSize, HeaderSize = 38, TagSize = 32, Chunk = 65536;

    private static (byte[] Encryption, byte[] Authentication) DeriveKeys(byte[] key, byte[] salt)
    {
        byte[] enc = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/enc"u8.ToArray());
        byte[] auth = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "vault34/mac"u8.ToArray());
        return (enc, auth);
    }

    private static (SymmetricCipherContext Context, IncrementalHash Mac) Open(byte[] key, byte[] header)
    {
        if (key.Length != 32) throw new InvalidDataException("Файл ключа должен содержать ровно 32 байта.");
        if (!header.AsSpan(0, 4).SequenceEqual("MAI4"u8) || header[4] != 1)
            throw new InvalidDataException("Неизвестный формат контейнера.");
        var (enc, auth) = DeriveKeys(key, header[6..22]);
        try
        {
            ISymmetricCipher cipher = (Algorithm)header[5] switch
            {
                Algorithm.RC6 => new RC6(),
                Algorithm.Serpent => new Serpent(),
                _ => throw new InvalidDataException("Неизвестный алгоритм.")
            };
            var context = new SymmetricCipherContext(cipher, enc, EncryptionMode.Cbc,
                CryptoLab.PaddingMode.Pkcs7, header[22..]);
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

    public static async Task EncryptAsync(Stream input, Stream output, Algorithm algorithm, byte[] key)
    {
        byte[] header = RandomNumberGenerator.GetBytes(HeaderSize);
        "MAI4"u8.CopyTo(header);
        header[4] = 1;
        header[5] = (byte)algorithm;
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
        long cipherLength = input.Length - HeaderSize - TagSize;
        if (cipherLength < Block || cipherLength % Block != 0)
            throw new InvalidDataException("Неверная длина контейнера.");
        var header = new byte[HeaderSize];
        await input.ReadExactlyAsync(header);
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

        input.Position = HeaderSize;
        await context.DecryptAsync(input, output, cipherLength);
    }
}
