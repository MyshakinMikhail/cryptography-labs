using System.Numerics;
using CryptoLab;
using CryptoLab3;

namespace CryptoLab3.Demo;

internal static class Checks
{
    internal static async Task Run()
    {
        var field = new GaloisFieldService();
        var moduli = field.IrreducibleModuli();
        Require(moduli.Count == 30 && moduli.Distinct().Count() == 30, "degree-eight modulus count");
        Require(field.Add(0x57, 0x83) == 0xd4 && field.Multiply(0x57, 0x13, 0x1b) == 0xfe, "field arithmetic");
        Require(field.Inverse(0x53, 0x1b) == 0xca, "AES field inverse");
        foreach (var modulus in moduli)
            for (var a = 1; a < 256; a++)
                Require(field.Multiply((byte)a, field.Inverse((byte)a, modulus), modulus) == 1, "inverse");
        Throws<ArgumentException>(() => field.Multiply(1, 2, 1));
        Throws<ArgumentException>(() => field.Inverse(1, 1));
        Throws<DivideByZeroException>(() => field.Inverse(0, 0x1b));
        Console.WriteLine("OK  GF(2⁸) — 30 модулей, 7650 обратных элементов и исключения");

        CheckFactors(field);
        Console.WriteLine("OK  Разложение полиномов — кратности, степень 127 и поля расширения");
        CheckVectors();
        Console.WriteLine("OK  9 контрольных векторов Rijndael — шифрование и дешифрование");

        var random = new Random(2026);
        int[] sizes = [16, 24, 32];
        foreach (var blockSize in sizes)
        {
            var block = Bytes(random, blockSize);
            foreach (var keySize in sizes)
            {
                var key = Bytes(random, keySize);
                var ciphertexts = new HashSet<string>();
                foreach (var modulus in moduli)
                {
                    var cipher = new RijndaelCipher(blockSize, modulus);
                    cipher.SetKey(key);
                    var buffer = block.ToArray();
                    cipher.EncryptBlock(buffer, buffer);
                    ciphertexts.Add(Convert.ToHexString(buffer));
                    cipher.DecryptBlock(buffer, buffer);
                    Require(buffer.SequenceEqual(block), "in-place decryption");
                }
                Require(ciphertexts.Count == 30, "changing the modulus must change these ciphertexts");
            }
        }
        Throws<ArgumentException>(() => new RijndaelCipher(16, 1));
        Throws<ArgumentOutOfRangeException>(() => new RijndaelCipher(20));
        var unkeyed = new RijndaelCipher();
        Throws<InvalidOperationException>(() => unkeyed.EncryptBlock(new byte[16], new byte[16]));
        Throws<ArgumentException>(() => unkeyed.SetKey(new byte[8]));
        Console.WriteLine("OK  Все 270 сочетаний модуля, размера блока и размера ключа");

        var cases = 0;
        foreach (var mode in Enum.GetValues<EncryptionMode>())
        foreach (var padding in Enum.GetValues<PaddingMode>())
        foreach (var blockSize in sizes)
        foreach (var keySize in sizes)
        {
            var modulus = moduli[cases++ % moduli.Count];
            var context = Context(random, blockSize, keySize, modulus, mode, padding);
            foreach (var length in new[] { 0, blockSize, 3 * blockSize + 1 })
            {
                var input = Bytes(random, length);
                if (length > 0) input[^1] = 0;
                var encrypted = await context.EncryptAsync(input);
                Require(encrypted.Length == context.GetCiphertextLength(length), "padded length");
                var restored = await context.DecryptAsync(encrypted, padding == PaddingMode.Zeros ? length : null);
                Require(input.SequenceEqual(restored), $"{mode}, {padding}, {length} bytes");
            }
        }
        Console.WriteLine($"OK  {cases} сочетания режима, набивки и размеров, по 3 длины сообщения");
    }

    private static void CheckFactors(GaloisFieldService field)
    {
        Require(field.Factor(1).Count == 0, "factorization of one");
        Throws<ArgumentOutOfRangeException>(() => field.Factor(0));
        Throws<ArgumentException>(() => field.Factor(7, 5));
        // Independent trial division for every nonzero binary polynomial below degree nine.
        for (var value = 2; value < 512; value++)
        {
            var remaining = value;
            var expected = new List<int>();
            for (var divisor = 2; divisor <= remaining; divisor++)
            {
                while (remaining >= divisor)
                {
                    var rest = remaining;
                    var quotient = 0;
                    var divisorDegree = BitOperations.Log2((uint)divisor);
                    for (var s = BitOperations.Log2((uint)rest) - divisorDegree; s >= 0; s--)
                    {
                        if ((rest & (1 << (s + divisorDegree))) == 0) continue;
                        rest ^= divisor << s;
                        quotient |= 1 << s;
                    }
                    if (rest != 0) break;
                    expected.Add(divisor);
                    remaining = quotient;
                }
            }
            var actual = field.Factor(value).SelectMany(f =>
                Enumerable.Repeat((int)PackBinary(f), f.Multiplicity)).Order();
            Require(actual.SequenceEqual(expected), $"factorization of 0x{value:X}");
        }

        var large = (BigInteger.One << 127) | 1;
        var factors = field.Factor(large);
        Require(factors.Count == 19 && factors.Count(f => f.Coefficients.Count == 8) == 18, "degree 127");
        BigInteger product = 1;
        foreach (var factor in factors)
        {
            var previous = product;
            product = 0;
            for (var i = 0; i < factor.Coefficients.Count; i++)
                if (factor.Coefficients[i].IsOne) product ^= previous << i;
            Require(factor.Multiplicity == 1, "square-free factors");
        }
        Require(product == large, "reconstructed degree-127 polynomial");

        // (x²+x+1)^2 splits as (x+t)^2 (x+t+1)^2 in GF(4).
        var split = field.Factor(0b10101, 0b111);
        Require(split.Count == 2 && split.All(f => f.Multiplicity == 2 && f.Coefficients.Count == 2
                && f.Coefficients[1].IsOne) &&
            split.Select(f => f.Coefficients[0]).Order().SequenceEqual(new BigInteger[] { 2, 3 }), "GF(4)");
        var gf4 = field.Factor(0b11111, 0b111);
        Require(gf4.Count == 2 && gf4.All(f => f.Multiplicity == 1 && f.Coefficients.Count == 3
                && f.Coefficients[0].IsOne && f.Coefficients[2].IsOne)
            && gf4.Select(f => f.Coefficients[1]).Order().SequenceEqual(new BigInteger[] { 2, 3 }),
            "quadratics over GF(4)");
        var gf256 = field.Factor(0x11b, 0x11b);
        Require(gf256.Count == 8 && gf256.All(f => f.Coefficients.Count == 2 && f.Coefficients[1].IsOne),
            "eight linear factors over GF(256)");
        foreach (var f in gf256)
        {
            var root = (byte)f.Coefficients[0];
            byte value = 1;
            for (var i = 7; i >= 0; i--)
                value = field.Add(field.Multiply(value, root, 0x1b), (byte)((0x11b >> i) & 1));
            Require(value == 0, "GF(256) root");
        }
    }

    private static BigInteger PackBinary(PolynomialFactor f)
    {
        BigInteger packed = 0;
        for (var i = 0; i < f.Coefficients.Count; i++)
        {
            Require(f.Coefficients[i].IsZero || f.Coefficients[i].IsOne, "binary coefficient");
            packed |= f.Coefficients[i] << i;
        }
        return packed;
    }

    private static void CheckVectors()
    {
        var aesInput = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        byte[] aesKey = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var aes = new RijndaelCipher();
        var schedule = aes.KeyExpander.ExpandKey(aesKey.AsSpan(0, 16));
        Require(schedule.Count == 11 && Convert.ToHexString(schedule[1]) == "D6AA74FDD2AF72FADAA678F1D6AB76FE",
            "AES-128 first round key");
        var initialState = Convert.FromHexString("00102030405060708090a0b0c0d0e0f0");
        Require(Convert.ToHexString(aes.RoundTransformation.Transform(initialState, schedule[1]))
            == "89D810E8855ACE682D1843D8CB128FE4", "AES-128 first round");
        var wideInput = Convert.FromHexString("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8");
        var wideKey = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe");
        (int Block, int Key, string Expected)[] vectors =
        [
            (16, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (16, 24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (16, 32, "8ea2b7ca516745bfeafc49904b496089"),
            (24, 16, "b24d275489e82bb8f7375e0d5fcdb1f481757c538b65148a"),
            (24, 24, "725ae43b5f3161de806a7c93e0bca93c967ec1ae1b71e1cf"),
            (24, 32, "0ebacf199e3315c2e34b24fcc7c46ef4388aa475d66c194c"),
            (32, 16, "7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19"),
            (32, 24, "5d7101727bb25781bf6715b0e6955282b9610e23a43c2eb062699f0ebf5887b2"),
            (32, 32, "a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a")
        ];
        foreach (var (block, key, expected) in vectors)
        {
            var input = (block == 16 ? aesInput : wideInput)[..block];
            var cipher = new RijndaelCipher(block);
            cipher.SetKey((block == 16 ? aesKey : wideKey).AsSpan(0, key));
            var output = new byte[block];
            var known = Convert.FromHexString(expected);
            cipher.EncryptBlock(input, output);
            Require(output.SequenceEqual(known), $"encryption vector {block * 8}/{key * 8}");
            cipher.DecryptBlock(known, output);
            Require(output.SequenceEqual(input), $"decryption vector {block * 8}/{key * 8}");
        }
    }

    internal static SymmetricCipherContext Context(Random random, int block, int key, byte modulus,
        EncryptionMode mode, PaddingMode padding)
    {
        var delta = Bytes(random, block);
        delta[^1] |= 1;
        return new SymmetricCipherContext(new RijndaelCipher(block, modulus), Bytes(random, key),
            mode, padding, Bytes(random, block), mode == EncryptionMode.RandomDelta ? [delta] : []);
    }

    internal static byte[] Bytes(Random random, int count)
    {
        var bytes = new byte[count];
        random.NextBytes(bytes);
        return bytes;
    }

    internal static void Require(bool condition, string detail)
    {
        if (!condition) throw new InvalidOperationException($"Проверка не прошла — {detail}");
    }

    private static void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
