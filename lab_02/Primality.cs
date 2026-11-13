using System.Numerics;

namespace CryptoLab2;

public interface IPrimalityTest
{
    bool IsProbablyPrime(BigInteger value, double minimumProbability);
}

/// <summary>Template Method: validation, trivial cases, rounds, final acceptance hook.</summary>
public abstract class PrimalityTest(RandomIntegers? random = null) : IPrimalityTest
{
    protected RandomIntegers Random { get; } = random ?? new();
    protected abstract double RoundErrorBound { get; }

    public static void ValidateProbability(double probability)
    {
        if (!double.IsFinite(probability) || probability < 0.5 || probability >= 1)
            throw new ArgumentOutOfRangeException(nameof(probability), "Ожидается вероятность из [0.5, 1).");
    }

    public int RequiredRounds(double minimumProbability)
    {
        ValidateProbability(minimumProbability);
        int rounds = 0;
        double error = 1;
        do { rounds++; error *= RoundErrorBound; } while (error > 1 - minimumProbability);
        return rounds;
    }

    public bool IsProbablyPrime(BigInteger value, double minimumProbability)
    {
        int rounds = RequiredRounds(minimumProbability);
        if (value < 2) return false;
        if (value == 2 || value == 3) return true;
        if (value.IsEven) return false;
        for (int i = 0; i < rounds; i++)
        {
            var basis = 2 + Random.Below(value - 3); // Uniform independent bases in [2, n-2].
            if (!PassesRound(value, basis)) return false;
        }
        return ConfirmAcceptance(value, minimumProbability);
    }

    // Public to demonstrate pseudoprimes and to verify known witnesses independently.
    public bool PassesRound(BigInteger value, BigInteger basis)
    {
        if (value < 5 || value.IsEven) throw new ArgumentOutOfRangeException(nameof(value));
        if (basis < 2 || basis > value - 2) throw new ArgumentOutOfRangeException(nameof(basis));
        return NumberTheory.Gcd(basis, value) == 1 && TestIteration(value, basis);
    }

    protected abstract bool TestIteration(BigInteger value, BigInteger basis);
    protected virtual bool ConfirmAcceptance(BigInteger value, double probability) => true;
}

/// <summary>
/// Fermat rounds followed by Miller-Rabin certification of the requested error bound.
/// Pure Fermat rounds alone do not give a universal 2^-t bound (Carmichael numbers).
/// </summary>
public sealed class FermatPrimalityTest(RandomIntegers? random = null) : PrimalityTest(random)
{
    // This sets the preliminary screening effort, NOT a bound for pure Fermat.
    protected override double RoundErrorBound => 0.5;
    protected override bool TestIteration(BigInteger n, BigInteger a) => NumberTheory.ModPow(a, n - 1, n) == 1;
    protected override bool ConfirmAcceptance(BigInteger n, double probability) =>
        new MillerRabinPrimalityTest(Random).IsProbablyPrime(n, probability);
}

public sealed class SolovayStrassenPrimalityTest(RandomIntegers? random = null) : PrimalityTest(random)
{
    protected override double RoundErrorBound => 0.5;
    protected override bool TestIteration(BigInteger n, BigInteger a) =>
        NumberTheory.ModPow(a, (n - 1) / 2, n) == NumberTheory.Mod(NumberTheory.Jacobi(a, n), n);
}

public sealed class MillerRabinPrimalityTest(RandomIntegers? random = null) : PrimalityTest(random)
{
    protected override double RoundErrorBound => 0.25;
    protected override bool TestIteration(BigInteger n, BigInteger a)
    {
        BigInteger odd = n - 1;
        int s = 0;
        while (odd.IsEven) { odd >>= 1; s++; }
        var x = NumberTheory.ModPow(a, odd, n);
        if (x == 1 || x == n - 1) return true;
        for (int r = 1; r < s; r++)
        {
            x = x * x % n;
            if (x == n - 1) return true;
            if (x == 1) return false;
        }
        return false;
    }
}
