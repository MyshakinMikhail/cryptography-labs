using System.Buffers.Binary;
using System.Numerics;
using static System.Numerics.BitOperations;

namespace Vault.Crypto;

public enum Algorithm : byte { RC6 = 1, Serpent = 2 }

public interface IBlockCipher
{
    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}

internal static class Words
{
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

public sealed class RC6 : IBlockCipher
{
    private readonly uint[] keys = new uint[44];

    public RC6(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("Требуется 32-байтовый ключ.");
        Span<uint> words = stackalloc uint[8];
        Words.Read(key, words);
        keys[0] = 0xB7E15163;
        for (int i = 1; i < keys.Length; i++) keys[i] = unchecked(keys[i - 1] + 0x9E3779B9);
        uint a = 0, b = 0;
        for (int k = 0; k < 3 * keys.Length; k++)
        {
            int i = k % keys.Length, j = k % words.Length;
            a = keys[i] = RotateLeft(unchecked(keys[i] + a + b), 3);
            b = words[j] = RotateLeft(unchecked(words[j] + a + b), (int)(a + b));
        }
    }

    private static uint Mix(uint word) => RotateLeft(unchecked(word * (2 * word + 1)), 5);

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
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

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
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
