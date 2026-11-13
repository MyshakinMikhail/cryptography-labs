using System.Numerics;

namespace CryptoLab2;

public interface IRandomBytes
{
    void Fill(Span<byte> bytes);
}

/// <summary>OS entropy on macOS/Linux; no cryptography library dependency.</summary>
public sealed class OsRandomBytes : IRandomBytes
{
    public void Fill(Span<byte> bytes)
    {
        using var stream = File.OpenRead("/dev/urandom");
        stream.ReadExactly(bytes);
    }
}

public sealed class RandomIntegers(IRandomBytes? source = null)
{
    private readonly IRandomBytes source = source ?? new OsRandomBytes();

    public BigInteger Below(BigInteger upperExclusive)
    {
        if (upperExclusive <= 0) throw new ArgumentOutOfRangeException(nameof(upperExclusive));
        if (upperExclusive == 1) return 0;
        int bits = NumberTheory.BitLength(upperExclusive - 1);
        var bytes = new byte[(bits + 7) / 8];
        while (true)
        {
            source.Fill(bytes);
            bytes[0] &= (byte)(0xff >> (8 * bytes.Length - bits));
            var value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            // Rejection sampling: unlike value % upperExclusive, this has no modulo bias.
            if (value < upperExclusive) return value;
        }
    }

    public BigInteger OddWithBitLength(int bits)
    {
        if (bits < 2 || bits > 16384) throw new ArgumentOutOfRangeException(nameof(bits));
        return Below(BigInteger.One << (bits - 1)) | (BigInteger.One << (bits - 1)) | 1;
    }
}
