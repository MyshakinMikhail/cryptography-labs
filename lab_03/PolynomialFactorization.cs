using System.Numerics;

namespace CryptoLab3;

internal sealed class PolynomialFactorization
{
    private readonly BigInteger _fieldModulus;
    private readonly int _fieldDegree;
    private readonly List<PolynomialFactor> _factors = [];

    private PolynomialFactorization(BigInteger fieldModulus)
    {
        if (fieldModulus < 2 || !BinaryPolynomial.IsIrreducible(fieldModulus))
            throw new ArgumentException("The field requires an irreducible binary modulus.", nameof(fieldModulus));
        _fieldModulus = fieldModulus;
        _fieldDegree = BinaryPolynomial.Degree(fieldModulus);
    }

    internal static IReadOnlyList<PolynomialFactor> Factor(BigInteger polynomial, BigInteger fieldModulus)
    {
        if (polynomial < 1)
            throw new ArgumentOutOfRangeException(nameof(polynomial), "Expected a nonzero binary polynomial.");
        var factorization = new PolynomialFactorization(fieldModulus);
        factorization.SplitByMultiplicity(polynomial, 1);
        return factorization._factors;
    }

    private void SplitByMultiplicity(BigInteger f, int scale)
    {
        if (f.IsOne) return;
        BigInteger derivative = 0;
        for (var i = 1; i <= BinaryPolynomial.Degree(f); i += 2)
            derivative |= ((f >> i) & 1) << (i - 1);

        var repeated = BinaryPolynomial.Gcd(f, derivative);
        var remaining = BinaryPolynomial.Divide(f, repeated).Quotient;
        for (var multiplicity = 1; !remaining.IsOne; multiplicity++)
        {
            var common = BinaryPolynomial.Gcd(remaining, repeated);
            var group = BinaryPolynomial.Divide(remaining, common).Quotient;
            if (!group.IsOne) SplitSquareFree(group, checked(scale * multiplicity));
            remaining = common;
            repeated = BinaryPolynomial.Divide(repeated, common).Quotient;
        }

        if (repeated.IsOne) return;
        // In characteristic two the remaining polynomial is a perfect square.
        BigInteger root = 0;
        for (var i = 0; i <= BinaryPolynomial.Degree(repeated); i += 2)
            root |= ((repeated >> i) & 1) << (i / 2);
        SplitByMultiplicity(root, checked(2 * scale));
    }

    private void SplitSquareFree(BigInteger binary, int multiplicity)
    {
        var degree = BinaryPolynomial.Degree(binary);
        var polynomial = new BigInteger[degree + 1];
        for (var i = 0; i <= degree; i++) polynomial[i] = (binary >> i) & 1;
        var factors = new List<BigInteger[]> { polynomial };
        if (degree > 1)
        {
            foreach (var idempotent in BerlekampBasis(binary))
            {
                // On every irreducible component e^2=e implies e is zero or one.
                // gcd(f,e) picks out exactly the components on which e is zero.
                for (var i = factors.Count - 1; i >= 0; i--)
                {
                    var f = factors[i];
                    if (f.Length <= 2) continue;
                    var divisor = Gcd(f, idempotent);
                    if (divisor.Length == 1 || divisor.Length == f.Length) continue;
                    factors[i] = divisor;
                    factors.Add(Divide(f, divisor).Quotient);
                }
            }
        }
        foreach (var f in factors) _factors.Add(new PolynomialFactor(f, multiplicity));
    }

    // Kernel of u -> u^2 + u over GF(2), including n binary coordinates per coefficient.
    // Bit plane j stores the coefficients of t^j at all powers of x.
    private IEnumerable<BigInteger[]> BerlekampBasis(BigInteger f)
    {
        var degree = BinaryPolynomial.Degree(f);
        var dimension = checked(degree * _fieldDegree);
        var pivots = new (BigInteger Image, BigInteger Preimage)[dimension];
        for (var j = 0; j < _fieldDegree; j++)
        {
            var fieldSquare = BinaryPolynomial.Divide(BigInteger.One << (2 * j), _fieldModulus).Remainder;
            BigInteger xSquare = 1;
            for (var i = 0; i < degree; i++)
            {
                var preimage = BigInteger.One << (j * degree + i);
                var image = preimage;
                for (var plane = 0; plane < _fieldDegree; plane++)
                    if (!((fieldSquare >> plane) & 1).IsZero)
                        image ^= xSquare << (plane * degree);
                xSquare = BinaryPolynomial.Divide(xSquare << 2, f).Remainder;

                while (!image.IsZero)
                {
                    var pivot = BinaryPolynomial.Degree(image);
                    if (pivots[pivot].Image.IsZero)
                    {
                        pivots[pivot] = (image, preimage);
                        break;
                    }
                    image ^= pivots[pivot].Image;
                    preimage ^= pivots[pivot].Preimage;
                }
                if (!image.IsZero || preimage.IsOne) continue;

                var coefficients = new BigInteger[degree];
                for (var bit = 0; !preimage.IsZero; bit++, preimage >>= 1)
                    if (!preimage.IsEven) coefficients[bit % degree] |= BigInteger.One << (bit / degree);
                yield return Trim(coefficients);
            }
        }
    }

    private BigInteger Product(BigInteger a, BigInteger b)
    {
        if (a.IsOne || b.IsZero) return b;
        if (b.IsOne || a.IsZero) return a;
        return BinaryPolynomial.Divide(BinaryPolynomial.Multiply(a, b), _fieldModulus).Remainder;
    }

    // All divisors are monic. Coefficients are ordered from constant to leading.
    private (BigInteger[] Quotient, BigInteger[] Remainder) Divide(BigInteger[] a, BigInteger[] b)
    {
        var remainder = (BigInteger[])a.Clone();
        var quotient = new BigInteger[Math.Max(0, a.Length - b.Length + 1)];
        for (var i = quotient.Length - 1; i >= 0; i--)
        {
            var leading = remainder[i + b.Length - 1];
            quotient[i] = leading;
            if (leading.IsZero) continue;
            for (var j = 0; j < b.Length; j++)
                remainder[i + j] ^= Product(leading, b[j]);
        }
        return (Trim(quotient), Trim(remainder));
    }

    private BigInteger[] Gcd(BigInteger[] a, BigInteger[] b)
    {
        while (b.Length > 0)
        {
            if (!b[^1].IsOne)
            {
                var inverse = BinaryPolynomial.Inverse(b[^1], _fieldModulus);
                b = b.Select(c => Product(c, inverse)).ToArray();
            }
            (a, b) = (b, Divide(a, b).Remainder);
        }
        return a;
    }

    private static BigInteger[] Trim(BigInteger[] coefficients)
    {
        var length = coefficients.Length;
        while (length > 0 && coefficients[length - 1].IsZero) length--;
        return length == coefficients.Length ? coefficients : coefficients[..length];
    }
}
