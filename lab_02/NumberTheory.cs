using System.Numerics;

namespace CryptoLab2;

public readonly record struct BezoutResult(BigInteger Gcd, BigInteger X, BigInteger Y);
public readonly record struct PrimePower(BigInteger Prime, int Exponent);

/// <summary>Stateless arithmetic; no built-in GCD, ModPow or factorization.</summary>
public static class NumberTheory
{
    public static BigInteger Abs(BigInteger n) => n < 0 ? -n : n;

    public static BigInteger Mod(BigInteger a, BigInteger modulus)
    {
        if (modulus <= 0) throw new ArgumentOutOfRangeException(nameof(modulus));
        var r = a % modulus;
        return r < 0 ? r + modulus : r;
    }

    public static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        a = Abs(a); b = Abs(b);
        while (b != 0) (a, b) = (b, a % b);
        return a;
    }

    public static BezoutResult ExtendedGcd(BigInteger a, BigInteger b)
    {
        var (r0, r1) = (Abs(a), Abs(b));
        BigInteger x0 = 1, x1 = 0, y0 = 0, y1 = 1;
        while (r1 != 0)
        {
            var q = r0 / r1;
            (r0, r1) = (r1, r0 - q * r1);
            (x0, x1) = (x1, x0 - q * x1);
            (y0, y1) = (y1, y0 - q * y1);
        }
        return new(r0, a < 0 ? -x0 : x0, b < 0 ? -y0 : y0);
    }

    public static BigInteger BinaryGcd(BigInteger a, BigInteger b)
    {
        a = Abs(a); b = Abs(b);
        if (a == 0) return b;
        if (b == 0) return a;
        int shift = 0;
        while (a.IsEven && b.IsEven) { a >>= 1; b >>= 1; shift++; }
        while (a.IsEven) a >>= 1;
        do
        {
            while (b.IsEven) b >>= 1;
            if (a > b) (a, b) = (b, a);
            b -= a;
        } while (b != 0);
        return a << shift;
    }

    public static BigInteger Pow(BigInteger a, int exponent)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        BigInteger result = 1;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0) result *= a;
            a *= a;
            exponent >>= 1;
        }
        return result;
    }

    public static BigInteger ModPow(BigInteger a, BigInteger exponent, BigInteger modulus)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        a = Mod(a, modulus);
        BigInteger result = 1 % modulus;
        while (exponent > 0)
        {
            if (!exponent.IsEven) result = result * a % modulus;
            a = a * a % modulus;
            exponent >>= 1;
        }
        return result;
    }

    public static BigInteger Inverse(BigInteger a, BigInteger modulus)
    {
        if (modulus <= 1) throw new ArgumentOutOfRangeException(nameof(modulus));
        var bezout = ExtendedGcd(a, modulus);
        if (bezout.Gcd != 1) throw new ArgumentException("Обратный элемент не существует.");
        return Mod(bezout.X, modulus);
    }

    public static int Jacobi(BigInteger a, BigInteger n)
    {
        if (n <= 0 || n.IsEven) throw new ArgumentOutOfRangeException(nameof(n));
        a = Mod(a, n);
        int sign = 1;
        while (a != 0)
        {
            while (a.IsEven)
            {
                a >>= 1;
                var residue = n % 8;
                if (residue == 3 || residue == 5) sign = -sign;
            }
            (a, n) = (n, a);
            if (a % 4 == 3 && n % 4 == 3) sign = -sign;
            a %= n;
        }
        return n == 1 ? sign : 0;
    }

    // Primality of p is a mathematical precondition; no hidden trial division.
    public static int Legendre(BigInteger a, BigInteger p)
    {
        if (p < 3 || p.IsEven) throw new ArgumentOutOfRangeException(nameof(p));
        var result = ModPow(a, (p - 1) / 2, p);
        if (result == 0) return 0;
        if (result == 1) return 1;
        if (result == p - 1) return -1;
        throw new ArgumentException("Знаменатель символа Лежандра должен быть простым.", nameof(p));
    }

    public static IReadOnlyList<PrimePower> Factorize(BigInteger n)
    {
        if (n < 1) throw new ArgumentOutOfRangeException(nameof(n));
        var result = new List<PrimePower>();
        for (BigInteger p = 2; p * p <= n; p = p == 2 ? 3 : p + 2)
        {
            int exponent = 0;
            while (n % p == 0) { n /= p; exponent++; }
            if (exponent > 0) result.Add(new(p, exponent));
        }
        if (n > 1) result.Add(new(n, 1));
        return result.AsReadOnly();
    }

    public static BigInteger TotientByDefinition(BigInteger n)
    {
        if (n < 1) throw new ArgumentOutOfRangeException(nameof(n));
        BigInteger count = 0;
        for (BigInteger k = 1; k <= n; k++) if (Gcd(k, n) == 1) count++;
        return count;
    }

    public static BigInteger TotientByFactorization(BigInteger n)
    {
        var result = n;
        foreach (var factor in Factorize(n)) result = result / factor.Prime * (factor.Prime - 1);
        return result;
    }

    /// <summary>Real part of DFT coefficient 1; bounded double-precision calculation.</summary>
    public static BigInteger TotientByFourier(int n)
    {
        if (n < 1 || n > 100_000) throw new ArgumentOutOfRangeException(nameof(n), "Ожидается 1 <= n <= 100000.");
        double sum = 0, correction = 0;
        for (int k = 1; k <= n; k++)
        {
            // Kahan summation reduces cancellation error in the DFT sum.
            double term = (double)Gcd(k, n) * Math.Cos(2 * Math.PI * k / n) - correction;
            double next = sum + term;
            correction = (next - sum) - term;
            sum = next;
        }
        double rounded = Math.Round(sum);
        if (Math.Abs(sum - rounded) > 1e-5) throw new ArithmeticException("Недостаточная точность DFT.");
        return new BigInteger(rounded);
    }

    public static BigInteger Carmichael(BigInteger n)
    {
        BigInteger result = 1;
        foreach (var (p, exponent) in Factorize(n))
        {
            var part = p == 2 && exponent >= 3
                ? Pow(2, exponent - 2)
                : (p - 1) * Pow(p, exponent - 1);
            result = result / Gcd(result, part) * part;
        }
        return result;
    }

    public static int BitLength(BigInteger n)
    {
        if (n < 0) throw new ArgumentOutOfRangeException(nameof(n));
        int bits = 0;
        while (n > 0) { n >>= 1; bits++; }
        return bits;
    }

    public static BigInteger IntegerSqrt(BigInteger n)
    {
        if (n < 0) throw new ArgumentOutOfRangeException(nameof(n));
        if (n < 2) return n;
        BigInteger x = BigInteger.One << ((BitLength(n) + 1) / 2);
        while (true)
        {
            var next = (x + n / x) / 2;
            if (next >= x) return x;
            x = next;
        }
    }
}
