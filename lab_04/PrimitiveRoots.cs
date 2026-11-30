using System.Numerics;
using CryptoLab2;

namespace CryptoLab4;

internal static class PrimitiveRoots
{
    // Returns the order of the unit group and one generator if the group is cyclic.
    private static (BigInteger Order, BigInteger Generator)? FindGenerator(BigInteger n)
    {
        if (n < 2) throw new ArgumentOutOfRangeException(nameof(n), "Модуль должен быть не меньше 2.");
        if (n == 2) return (1, 1);
        if (n == 4) return (2, 3);
        if (n % 4 == 0) return null;

        var factors = NumberTheory.Factorize(n.IsEven ? n / 2 : n);
        if (factors.Count != 1) return null;
        var p = factors[0].Prime;
        var oddPart = n.IsEven ? n / 2 : n;
        var order = oddPart / p * (p - 1);
        var divisors = NumberTheory.Factorize(order);
        for (BigInteger g = 2; g < n; g++)
        {
            if (NumberTheory.Gcd(g, n) == 1 &&
                divisors.All(q => NumberTheory.ModPow(g, order / q.Prime, n) != 1))
                return (order, g);
        }
        throw new InvalidOperationException("Не найден порождающий элемент циклической группы.");
    }

    public static IEnumerable<BigInteger> Enumerate(BigInteger n)
    {
        if (n >= 2 && n <= 100_000)
        {
            foreach (var r in Members(Mask((int)n, out _), (int)n)) yield return r;
            yield break;
        }

        if (FindGenerator(n) is not { } group) yield break;
        BigInteger power = 1;
        for (BigInteger i = 1; i <= group.Order; i++)
        {
            power = power * group.Generator % n;
            if (NumberTheory.Gcd(i, group.Order) == 1) yield return power;
        }
    }

    // Bit r is set exactly when r has order phi(n). One modulus is held at a time.
    public static byte[] Mask(int n, out int count)
    {
        count = 0;
        if (FindGenerator(n) is not { } group) return [];
        int order = (int)group.Order;
        int generator = (int)group.Generator;
        var excluded = new bool[order + 1];
        foreach (var factor in NumberTheory.Factorize(order))
        {
            int q = (int)factor.Prime;
            for (int i = q; i <= order; i += q) excluded[i] = true;
        }

        var mask = new byte[(n + 7) / 8];
        long power = 1;
        for (int i = 1; i <= order; i++)
        {
            power = power * generator % n;
            if (excluded[i]) continue;
            int r = (int)power;
            mask[r >> 3] |= (byte)(1 << (r & 7));
            count++;
        }
        if (count != NumberTheory.TotientByFactorization(order))
            throw new InvalidOperationException($"Число корней для n={n} расходится с φ(φ(n)).");
        return mask;
    }

    public static IEnumerable<int> Members(byte[] mask, int n)
    {
        if (mask.Length == 0) yield break;
        for (int r = 1; r < n; r++)
            if ((mask[r >> 3] & (1 << (r & 7))) != 0) yield return r;
    }
}
