using System.Numerics;

namespace CryptoLab3;

// Bit i is the coefficient of x^i over GF(2).
internal static class BinaryPolynomial
{
    internal static int Degree(BigInteger value) => checked((int)value.GetBitLength()) - 1;

    internal static BigInteger Multiply(BigInteger left, BigInteger right)
    {
        BigInteger result = 0;
        while (right > 0)
        {
            if (!right.IsEven) result ^= left;
            left <<= 1;
            right >>= 1;
        }
        return result;
    }

    internal static (BigInteger Quotient, BigInteger Remainder) Divide(BigInteger value, BigInteger divisor)
    {
        if (divisor.IsZero) throw new DivideByZeroException();
        var degree = Degree(divisor);
        BigInteger quotient = 0;
        int shift;
        while ((shift = Degree(value) - degree) >= 0)
        {
            quotient |= BigInteger.One << shift;
            value ^= divisor << shift;
        }
        return (quotient, value);
    }

    internal static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        while (!b.IsZero) (a, b) = (b, Divide(a, b).Remainder);
        return a;
    }

    internal static bool IsIrreducible(BigInteger modulus)
    {
        var degree = Degree(modulus);
        if (degree < 1) return false;
        // Rabin's test checks x^(2^degree) = x modulo f and a GCD for each
        // distinct prime divisor p of degree, at exponent 2^(degree/p).
        var gcdSteps = new HashSet<int>();
        var remaining = degree;
        for (var prime = 2; prime <= remaining / prime; prime++)
        {
            if (remaining % prime != 0) continue;
            gcdSteps.Add(degree / prime);
            do
            {
                remaining /= prime;
            }
            while (remaining % prime == 0);
        }
        if (remaining > 1) gcdSteps.Add(degree / remaining);

        var x = Divide(2, modulus).Remainder;
        var power = x;
        for (var step = 1; ; step++)
        {
            power = Divide(Multiply(power, power), modulus).Remainder;
            if (step == degree) return power == x;
            if (gcdSteps.Contains(step) && !Gcd(modulus, power ^ x).IsOne) return false;
        }
    }

    internal static BigInteger Inverse(BigInteger value, BigInteger modulus)
    {
        BigInteger a = modulus, b = value, u = 0, v = 1;
        while (!b.IsZero)
        {
            var (quotient, remainder) = Divide(a, b);
            (a, b) = (b, remainder);
            (u, v) = (v, u ^ Multiply(quotient, v));
        }
        if (!a.IsOne) throw new DivideByZeroException("This element has no inverse.");
        return Divide(u, modulus).Remainder;
    }
}
