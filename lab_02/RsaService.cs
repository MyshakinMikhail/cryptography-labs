using System.Buffers.Binary;
using System.Numerics;

namespace CryptoLab2;

public sealed record RsaPublicKey(BigInteger N, BigInteger E);
public sealed record RsaPrivateKey(BigInteger N, BigInteger D);
public sealed record RsaKeyPair(RsaPublicKey PublicKey, RsaPrivateKey PrivateKey,
    BigInteger P, BigInteger Q, BigInteger Phi);

/// <summary>Educational raw RSA with reversible byte framing, not OAEP.</summary>
public sealed class RsaService
{
    public enum PrimalityKind { Fermat, SolovayStrassen, MillerRabin }

    public KeyGenerator Generator { get; }
    public RsaKeyPair Keys { get; private set; }

    public RsaService(PrimalityKind test, double minimumProbability, int primeBits,
        RandomIntegers? random = null)
    {
        Generator = new(test, minimumProbability, primeBits, random);
        Keys = Generator.Generate();
    }

    public RsaKeyPair RegenerateKeys(CancellationToken cancellationToken = default)
    {
        var newKeys = Generator.Generate(cancellationToken);
        Keys = newKeys;
        return newKeys;
    }

    public BigInteger Encrypt(BigInteger message) => Encrypt(message, Keys.PublicKey);
    public BigInteger Decrypt(BigInteger ciphertext) => Decrypt(ciphertext, Keys.PrivateKey);
    public byte[] Encrypt(byte[] message) => EncryptBytes(message, Keys.PublicKey);
    public byte[] Decrypt(byte[] ciphertext) => DecryptBytes(ciphertext, Keys.PrivateKey);

    public static BigInteger Encrypt(BigInteger message, RsaPublicKey key) => Transform(message, key.E, key.N);
    public static BigInteger Decrypt(BigInteger ciphertext, RsaPrivateKey key) => Transform(ciphertext, key.D, key.N);

    private static BigInteger Transform(BigInteger value, BigInteger exponent, BigInteger n)
    {
        if (n <= 1 || exponent <= 0) throw new ArgumentException("Некорректный RSA-ключ.");
        if (value < 0 || value >= n) throw new ArgumentOutOfRangeException(nameof(value), "Блок должен лежать в [0, n).");
        return NumberTheory.ModPow(value, exponent, n);
    }

    private static (int Plain, int Cipher) BlockSizes(BigInteger n)
    {
        int bits = NumberTheory.BitLength(n);
        if (bits < 9) throw new ArgumentException("Модуль слишком мал для байтового формата.");
        return ((bits - 1) / 8, (bits + 7) / 8);
    }

    public static byte[] EncryptBytes(ReadOnlySpan<byte> data, RsaPublicKey key)
    {
        if (key.E <= 0) throw new ArgumentException("Некорректная экспонента.");
        var (plainSize, cipherSize) = BlockSizes(key.N);
        int count = checked((int)((data.Length + (long)plainSize - 1) / plainSize));
        var output = new byte[checked(12 + count * cipherSize)];
        "R2B1"u8.CopyTo(output);
        BinaryPrimitives.WriteInt64LittleEndian(output.AsSpan(4), data.Length);
        for (int i = 0; i < count; i++)
        {
            int offset = i * plainSize;
            var block = data.Slice(offset, Math.Min(plainSize, data.Length - offset));
            var m = new BigInteger(block, isUnsigned: true, isBigEndian: true);
            WriteFixed(Encrypt(m, key), output.AsSpan(12 + i * cipherSize, cipherSize));
        }
        return output;
    }

    public static byte[] DecryptBytes(ReadOnlySpan<byte> data, RsaPrivateKey key)
    {
        if (key.D <= 0) throw new ArgumentException("Некорректная экспонента.");
        var (plainSize, cipherSize) = BlockSizes(key.N);
        if (data.Length < 12 || !data[..4].SequenceEqual("R2B1"u8)) throw new FormatException("Неизвестный формат RSA.");
        long length = BinaryPrimitives.ReadInt64LittleEndian(data[4..]);
        if (length < 0 || length > int.MaxValue) throw new FormatException("Недопустимая длина сообщения.");
        long count = (length + plainSize - 1) / plainSize;
        if (data.Length != 12 + count * cipherSize) throw new FormatException("Длина шифротекста не соответствует заголовку.");
        var output = new byte[(int)length];
        for (int i = 0; i < count; i++)
        {
            var c = new BigInteger(data.Slice(12 + i * cipherSize, cipherSize), isUnsigned: true, isBigEndian: true);
            int offset = i * plainSize;
            var destination = output.AsSpan(offset, Math.Min(plainSize, output.Length - offset));
            WriteFixed(Decrypt(c, key), destination);
        }
        return output;
    }

    private static void WriteFixed(BigInteger value, Span<byte> destination)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length > destination.Length) throw new FormatException("Блок не помещается в объявленную длину.");
        destination.Clear();
        bytes.CopyTo(destination[(destination.Length - bytes.Length)..]);
    }

    public sealed class KeyGenerator
    {
        public PrimalityKind TestKind { get; }
        public double MinimumProbability { get; }
        public double EffectiveProbability { get; }
        public int PrimeBits { get; }
        public BigInteger MinimumFermatSteps => BigInteger.One << Math.Max(8, PrimeBits - 10);
        private readonly PrimalityTest test;
        private readonly RandomIntegers random;

        public KeyGenerator(PrimalityKind test, double minimumProbability, int primeBits,
            RandomIntegers? random = null)
        {
            PrimalityTest.ValidateProbability(minimumProbability);
            if (primeBits < 16 || primeBits > 4096) throw new ArgumentOutOfRangeException(nameof(primeBits), "Ожидается 16..4096 бит на множитель.");
            TestKind = test;
            MinimumProbability = minimumProbability;
            // A minimum may be strengthened. Avoid accepting weak candidates at e.g. 0.5.
            EffectiveProbability = Math.Max(minimumProbability, 1 - Math.ScaleB(1.0, -48));
            PrimeBits = primeBits;
            this.random = random ?? new();
            this.test = test switch
            {
                PrimalityKind.Fermat => new FermatPrimalityTest(this.random),
                PrimalityKind.SolovayStrassen => new SolovayStrassenPrimalityTest(this.random),
                PrimalityKind.MillerRabin => new MillerRabinPrimalityTest(this.random),
                _ => throw new ArgumentOutOfRangeException(nameof(test))
            };
        }

        public BigInteger GeneratePrime(CancellationToken cancellationToken = default)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var candidate = random.OddWithBitLength(PrimeBits);
                if (test.IsProbablyPrime(candidate, EffectiveProbability)) return candidate;
            }
        }

        public RsaKeyPair Generate(CancellationToken cancellationToken = default)
        {
            BigInteger e = 65537;
            while (true)
            {
                var p = GeneratePrime(cancellationToken);
                var q = GeneratePrime(cancellationToken);
                if (p == q || NumberTheory.Abs(p - q) < (BigInteger.One << (PrimeBits - 3))) continue;
                var n = p * q;
                if (FermatSteps(p, q) < MinimumFermatSteps) continue;
                var phi = (p - 1) * (q - 1);
                if (NumberTheory.Gcd(e, phi) != 1) continue;
                var d = NumberTheory.Inverse(e, phi);
                if (NumberTheory.Pow(d, 4) <= n) continue;
                var pair = new RsaKeyPair(new(n, e), new(n, d), p, q, phi);
                // Large d excludes the classical bound; additionally reject actual recovery.
                if (WienerAttack.Recover(pair.PublicKey).Success) continue;
                return pair;
            }
        }

        /// <summary>Exact count of increments from ceil(sqrt(pq)) to (p+q)/2.</summary>
        public static BigInteger FermatSteps(BigInteger p, BigInteger q)
        {
            if (p <= 2 || q <= 2 || p.IsEven || q.IsEven) throw new ArgumentException("Ожидаются нечётные множители > 2.");
            var n = p * q;
            var start = NumberTheory.IntegerSqrt(n);
            if (start * start != n) start++;
            return (p + q) / 2 - start;
        }
    }
}
