using System.Numerics;

namespace CryptoLab3;

public sealed class GaloisFieldService
{
    // A byte stores the eight low coefficients. The leading x^8 is implicit.
    private static readonly bool[] Irreducible = Enumerable.Range(0, 256)
        .Select(low => BinaryPolynomial.IsIrreducible(0x100 | low)).ToArray();

    public byte Add(byte a, byte b) => (byte)(a ^ b);

    public bool IsIrreducible(byte modulus) => Irreducible[modulus];

    public IReadOnlyList<byte> IrreducibleModuli() => Enumerable.Range(0, 256)
        .Where(low => Irreducible[low]).Select(low => (byte)low).ToArray();

    internal void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
            throw new ArgumentException($"The modulus 0x{0x100 | modulus:X3} is reducible.", nameof(modulus));
    }

    public byte Multiply(byte a, byte b, byte modulus)
    {
        ValidateModulus(modulus);
        byte product = 0;
        while (b != 0)
        {
            if ((b & 1) != 0) product ^= a;
            var carry = (a & 0x80) != 0;
            a = (byte)(a << 1);
            if (carry) a ^= modulus;
            b >>= 1;
        }
        return product;
    }

    public byte Inverse(byte value, byte modulus)
    {
        ValidateModulus(modulus);
        return (byte)BinaryPolynomial.Inverse(value, 0x100 | modulus);
    }

    // fieldModulus specifies GF(2^n) in the polynomial basis. The default t gives GF(2).
    public IReadOnlyList<PolynomialFactor> Factor(BigInteger polynomial, BigInteger fieldModulus)
        => PolynomialFactorization.Factor(polynomial, fieldModulus);

    public IReadOnlyList<PolynomialFactor> Factor(BigInteger polynomial) => Factor(polynomial, 2);
}

public sealed record PolynomialFactor(IReadOnlyList<BigInteger> Coefficients, int Multiplicity);
