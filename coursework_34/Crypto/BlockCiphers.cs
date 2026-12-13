using System.Buffers.Binary;
using CryptoLab;
using static System.Numerics.BitOperations;

namespace Vault.Crypto;

public enum Algorithm : byte { RC6 = 1, Serpent = 2 }

internal static class Words
{
    public const int BlockSize = 16;

    public static void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize)
            throw new ArgumentException("Ожидается один блок из 16 байт.", nameof(input));
        if (output.Length < BlockSize)
            throw new ArgumentException("Для результата требуется не менее 16 байт.", nameof(output));
    }

    public static void Read(ReadOnlySpan<byte> bytes, Span<uint> words)
    {
        for (int i = 0; i < words.Length; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(4 * i)..]);
    }

    public static void Write(ReadOnlySpan<uint> words, Span<byte> bytes)
    {
        for (int i = 0; i < words.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(bytes[(4 * i)..], words[i]);
    }
}

public sealed class RC6 : ISymmetricCipher
{
    private volatile uint[]? _keys;

    public RC6() { }
    public RC6(ReadOnlySpan<byte> key) => SetKey(key);
    public int BlockSizeBytes => Words.BlockSize;
    public void SetKey(ReadOnlySpan<byte> key) => _keys = ExpandKey(key);

    private static uint[] ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("Требуется 32-байтовый ключ.");
        var keys = new uint[44];
        Span<uint> words = stackalloc uint[8];
        Words.Read(key, words);
        keys[0] = 0xB7E15163;
        for (int i = 1; i < keys.Length; i++) keys[i] = unchecked(keys[i - 1] + 0x9E3779B9);
        uint a = 0, b = 0;
        for (int k = 0; k < 3 * keys.Length; k++)
        {
            int i = k % keys.Length, j = k % words.Length;
            a = keys[i] = RotateLeft(unchecked(keys[i] + a + b), 3);
            b = words[j] = RotateLeft(unchecked(words[j] + a + b), unchecked((int)(a + b)));
        }
        return keys;
    }

    private static uint Mix(uint word) => RotateLeft(unchecked(word * (2 * word + 1)), 5);

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Words.ValidateBlock(input, output);
        var keys = _keys ?? throw new InvalidOperationException("Сначала установите ключ.");
        unchecked
        {
            Span<uint> w = stackalloc uint[4];
            Words.Read(input, w);
            uint a = w[0], b = w[1] + keys[0], c = w[2], d = w[3] + keys[1];
            for (int r = 1; r <= 20; r++)
            {
                uint t = Mix(b), u = Mix(d);
                a = RotateLeft(a ^ t, (int)u) + keys[2 * r];
                c = RotateLeft(c ^ u, (int)t) + keys[2 * r + 1];
                (a, b, c, d) = (b, c, d, a);
            }
            Words.Write([a + keys[42], b, c + keys[43], d], output);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Words.ValidateBlock(input, output);
        var keys = _keys ?? throw new InvalidOperationException("Сначала установите ключ.");
        unchecked
        {
            Span<uint> w = stackalloc uint[4];
            Words.Read(input, w);
            uint a = w[0] - keys[42], b = w[1], c = w[2] - keys[43], d = w[3];
            for (int r = 20; r >= 1; r--)
            {
                (a, b, c, d) = (d, a, b, c);
                uint t = Mix(b), u = Mix(d);
                c = RotateRight(c - keys[2 * r + 1], (int)t) ^ u;
                a = RotateRight(a - keys[2 * r], (int)u) ^ t;
            }
            Words.Write([a, b - keys[0], c, d - keys[1]], output);
        }
    }
}
