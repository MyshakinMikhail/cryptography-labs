using CryptoLab;
using static System.Numerics.BitOperations;

namespace Vault.Crypto;

public sealed class Serpent : ISymmetricCipher
{
    // Each row is one S-box from appendix A.5, in input-nibble order.
    private static readonly byte[][] Boxes = [
        [3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12],
        [15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4],
        [8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2],
        [0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14],
        [1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13],
        [15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1],
        [7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0],
        [1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6]
    ];
    private static readonly byte[][] Inverse = Boxes.Select(box =>
    {
        var inverse = new byte[16];
        for (byte i = 0; i < 16; i++) inverse[box[i]] = i;
        return inverse;
    }).ToArray();

    private volatile uint[]? _keys;

    public Serpent() { }
    public Serpent(ReadOnlySpan<byte> key) => SetKey(key);
    public int BlockSizeBytes => Words.BlockSize;
    public void SetKey(ReadOnlySpan<byte> key) => _keys = ExpandKey(key);

    private static uint[] ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("Требуется 32-байтовый ключ.");
        var keys = new uint[132];
        Span<uint> w = stackalloc uint[140];
        Words.Read(key, w[..8]);
        for (int i = 0; i < 132; i++)
            w[i + 8] = RotateLeft(w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ 0x9E3779B9 ^ (uint)i, 11);
        w[8..].CopyTo(keys);
        for (int i = 0; i < 33; i++) Substitute(keys.AsSpan(i * 4, 4), Boxes[(3 - i) & 7]);
        return keys;
    }

    // Bits at the same position of four words form a single four-bit S-box input.
    internal static void ApplyBox(Span<uint> x, int box, bool inverse) =>
        Substitute(x, inverse ? Inverse[box] : Boxes[box]);

    private static void Substitute(Span<uint> x, byte[] box)
    {
        uint a = 0, b = 0, c = 0, d = 0;
        for (int bit = 0; bit < 32; bit++)
        {
            uint index = ((x[0] >> bit) & 1) | (((x[1] >> bit) & 1) << 1)
                       | (((x[2] >> bit) & 1) << 2) | (((x[3] >> bit) & 1) << 3);
            uint value = box[index];
            a |= (value & 1) << bit;
            b |= ((value >> 1) & 1) << bit;
            c |= ((value >> 2) & 1) << bit;
            d |= (value >> 3) << bit;
        }
        x[0] = a; x[1] = b; x[2] = c; x[3] = d;
    }

    internal static void Linear(Span<uint> x)
    {
        x[0] = RotateLeft(x[0], 13);
        x[2] = RotateLeft(x[2], 3);
        x[1] = RotateLeft(x[1] ^ x[0] ^ x[2], 1);
        x[3] = RotateLeft(x[3] ^ x[2] ^ (x[0] << 3), 7);
        x[0] = RotateLeft(x[0] ^ x[1] ^ x[3], 5);
        x[2] = RotateLeft(x[2] ^ x[3] ^ (x[1] << 7), 22);
    }

    internal static void UndoLinear(Span<uint> x)
    {
        x[2] = RotateRight(x[2], 22) ^ x[3] ^ (x[1] << 7);
        x[0] = RotateRight(x[0], 5) ^ x[1] ^ x[3];
        x[3] = RotateRight(x[3], 7) ^ x[2] ^ (x[0] << 3);
        x[1] = RotateRight(x[1], 1) ^ x[0] ^ x[2];
        x[2] = RotateRight(x[2], 3);
        x[0] = RotateRight(x[0], 13);
    }

    private static void AddKey(Span<uint> x, uint[] keys, int round)
    {
        for (int j = 0; j < 4; j++) x[j] ^= keys[4 * round + j];
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Words.ValidateBlock(input, output);
        var keys = _keys ?? throw new InvalidOperationException("Сначала установите ключ.");
        Span<uint> x = stackalloc uint[4];
        Words.Read(input, x);
        for (int r = 0; r < 32; r++)
        {
            AddKey(x, keys, r);
            ApplyBox(x, r & 7, inverse: false);
            if (r < 31) Linear(x);
        }
        AddKey(x, keys, 32);
        Words.Write(x, output);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Words.ValidateBlock(input, output);
        var keys = _keys ?? throw new InvalidOperationException("Сначала установите ключ.");
        Span<uint> x = stackalloc uint[4];
        Words.Read(input, x);
        AddKey(x, keys, 32);
        for (int r = 31; r >= 0; r--)
        {
            if (r < 31) UndoLinear(x);
            ApplyBox(x, r & 7, inverse: true);
            AddKey(x, keys, r);
        }
        Words.Write(x, output);
    }
}
