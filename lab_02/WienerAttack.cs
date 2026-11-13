using System.Numerics;

namespace CryptoLab2;

public readonly record struct Convergent(BigInteger Numerator, BigInteger Denominator);
public sealed record WienerResult(
    bool Success, BigInteger? D, BigInteger? Phi, BigInteger? P, BigInteger? Q,
    IReadOnlyList<Convergent> Convergents);

public static class WienerAttack
{
    public static IEnumerable<Convergent> Expand(BigInteger numerator, BigInteger denominator)
    {
        if (numerator < 0) throw new ArgumentOutOfRangeException(nameof(numerator));
        if (denominator <= 0) throw new ArgumentOutOfRangeException(nameof(denominator));
        BigInteger h0 = 0, h1 = 1, k0 = 1, k1 = 0;
        while (denominator != 0)
        {
            var a = numerator / denominator;
            var h = a * h1 + h0;
            var k = a * k1 + k0;
            yield return new(h, k);
            (h0, h1) = (h1, h);
            (k0, k1) = (k1, k);
            (numerator, denominator) = (denominator, numerator % denominator);
        }
    }

    public static WienerResult Recover(RsaPublicKey key)
    {
        if (key.N <= 3 || key.E <= 1 || key.E >= key.N) throw new ArgumentException("Некорректный открытый ключ.");
        var tried = new List<Convergent>();
        foreach (var fraction in Expand(key.E, key.N))
        {
            tried.Add(fraction);
            var (k, d) = fraction;
            if (k == 0) continue;
            var edMinusOne = key.E * d - 1;
            if (edMinusOne % k != 0) continue;
            var phi = edMinusOne / k;
            if (phi <= 0 || phi >= key.N) continue;
            var sum = key.N - phi + 1;
            var discriminant = sum * sum - 4 * key.N;
            if (discriminant < 0) continue;
            var root = NumberTheory.IntegerSqrt(discriminant);
            if (root * root != discriminant || !(sum + root).IsEven) continue;
            var p = (sum - root) / 2;
            var q = (sum + root) / 2;
            if (p <= 1 || p == q || p * q != key.N) continue;
            return new(true, d, phi, p, q, tried.AsReadOnly());
        }
        return new(false, null, null, null, null, tried.AsReadOnly());
    }
}

public sealed class VulnerableRsaKeyGenerator
{
    private readonly RsaService.KeyGenerator primes;
    private readonly RandomIntegers random;

    public VulnerableRsaKeyGenerator(int primeBits = 64, double minimumProbability = 0.999999,
        RandomIntegers? random = null)
    {
        this.random = random ?? new();
        primes = new(RsaService.PrimalityKind.MillerRabin, minimumProbability, primeBits, this.random);
    }

    public RsaKeyPair Generate(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            var p = primes.GeneratePrime(cancellationToken);
            var q = primes.GeneratePrime(cancellationToken);
            if (p == q) continue;
            if (p > q) (p, q) = (q, p);
            var n = p * q;
            var phi = (p - 1) * (q - 1);
            var bound = NumberTheory.IntegerSqrt(NumberTheory.IntegerSqrt(n)) / 3;
            // Same bit length implies p < q < 2p. Strict 3d < n^(1/4).
            for (int attempt = 0; attempt < 1000; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var d = (3 + random.Below(bound - 3)) | 1;
                if (d >= bound || NumberTheory.Gcd(d, phi) != 1) continue;
                var e = NumberTheory.Inverse(d, phi);
                var pair = new RsaKeyPair(new(n, e), new(n, d), p, q, phi);
                if (WienerAttack.Recover(pair.PublicKey).D == d) return pair;
            }
        }
    }
}
