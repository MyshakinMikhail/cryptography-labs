using System.Numerics;
using CryptoLab2;

internal static class Checks
{
    private static int count;

    public static void Run()
    {
        count = 0;
        Arithmetic();
        Primality();
        Rsa();
        Attacks();
        Console.WriteLine($"Все проверки пройдены: {count} утверждений.");
    }

    private static void Arithmetic()
    {
        for (int a = -40; a <= 40; a++)
        for (int b = -40; b <= 40; b++)
        {
            int expected = 0;
            for (int d = 1; d <= Math.Max(Math.Abs(a), Math.Abs(b)); d++)
                if (a % d == 0 && b % d == 0) expected = d;
            Equal(expected, NumberTheory.Gcd(a, b), "Евклид");
            Equal(expected, NumberTheory.BinaryGcd(a, b), "Бинарный Евклид");
            var bezout = NumberTheory.ExtendedGcd(a, b);
            Equal(expected, bezout.Gcd, "Расширенный Евклид");
            Equal(bezout.Gcd, a * bezout.X + b * bezout.Y, "Безу");
        }
        for (int n = 1; n <= 500; n++)
        {
            var phi = NumberTheory.TotientByDefinition(n);
            Equal(phi, NumberTheory.TotientByFactorization(n), "Функция Эйлера: разложение");
            Equal(phi, NumberTheory.TotientByFourier(n), "Функция Эйлера: DFT");
            BigInteger product = 1;
            foreach (var factor in NumberTheory.Factorize(n)) product *= NumberTheory.Pow(factor.Prime, factor.Exponent);
            Equal(n, product, "Каноническое разложение");
        }
        Equal(40000, NumberTheory.TotientByFourier(100000), "DFT на верхней границе");
        for (int n = 1; n <= 100; n++)
        {
            int expected = 1;
            while (!Enumerable.Range(1, n).Where(a => NumberTheory.Gcd(a, n) == 1)
                       .All(a => SlowModPow(a, expected, n) == 1 % n)) expected++;
            Equal(expected, NumberTheory.Carmichael(n), "Минимальная общая экспонента");
        }
        Equal(80, NumberTheory.Carmichael(561), "Число Кармайкла 561");
        foreach (int p in new[] { 3, 5, 7, 11, 13, 17, 101 })
        for (int a = -p; a <= p; a++)
        {
            int residue = (a % p + p) % p;
            int expected = residue == 0 ? 0 : Enumerable.Range(1, p - 1).Any(x => x * x % p == residue) ? 1 : -1;
            Equal(expected, NumberTheory.Legendre(a, p), "Символ Лежандра");
            Equal(expected, NumberTheory.Jacobi(a, p), "Якоби на простом знаменателе");
        }
        Equal(-1, NumberTheory.Jacobi(1001, 9907), "Известный символ Якоби");
        Equal(1, NumberTheory.Jacobi(0, 1), "Якоби: знаменатель 1");
        for (int n = 1; n <= 101; n += 2)
        for (int a = -10; a <= 10; a++)
        {
            int expected = 1;
            foreach (var factor in NumberTheory.Factorize(n))
                for (int i = 0; i < factor.Exponent; i++) expected *= NumberTheory.Legendre(a, factor.Prime);
            Equal(expected, NumberTheory.Jacobi(a, n), "Мультипликативность Якоби");
        }
        for (int a = -10; a <= 10; a++)
        for (int e = 0; e <= 10; e++)
        for (int m = 1; m <= 15; m++)
            Equal(SlowModPow(a, e, m), NumberTheory.ModPow(a, e, m), "Возведение в степень");
        Equal(445, NumberTheory.ModPow(4, 13, 497), "Известная степень");
        Equal(2753, NumberTheory.Inverse(17, 3120), "Обратный элемент RSA");
        Equal(7, NumberTheory.Inverse(-3, 11), "Отрицательный обратимый элемент");
        for (int n = 0; n < 2000; n++) CheckSqrt(n);
        var huge = (BigInteger.One << 1024) + 12345;
        CheckSqrt(huge * huge - 1); CheckSqrt(huge * huge); CheckSqrt(huge * huge + 1);
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.ModPow(2, -1, 5));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.ModPow(2, 3, 0));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.Jacobi(1, 4));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.Legendre(1, 2));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.Factorize(0));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.TotientByDefinition(0));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.TotientByFourier(100001));
        Throws<ArgumentOutOfRangeException>(() => NumberTheory.IntegerSqrt(-1));
        Throws<ArgumentException>(() => NumberTheory.Inverse(6, 9));
        Console.WriteLine("2.1: арифметика, граничные случаи, DFT и независимый перебор: OK");
    }

    private static void Primality()
    {
        PrimalityTest[] tests = [new FermatPrimalityTest(Seeded(1)), new SolovayStrassenPrimalityTest(Seeded(2)), new MillerRabinPrimalityTest(Seeded(3))];
        foreach (var test in tests)
        {
            foreach (double invalid in new[] { 0.49, 1, -1, double.NaN, double.PositiveInfinity })
                Throws<ArgumentOutOfRangeException>(() => test.IsProbablyPrime(2, invalid));
            for (int n = -5; n <= 2000; n++)
                True(test.IsProbablyPrime(n, 1 - Math.ScaleB(1.0, -40)) == TrialPrime(n), $"{test.GetType().Name}: n={n}");
            foreach (int n in new[] { 561, 1105, 1729, 2465, 2821, 6601, 2047 })
                True(!test.IsProbablyPrime(n, 0.999999999), "Псевдопростое");
            True(!test.IsProbablyPrime(BigInteger.Parse("3215031751"), 0.999999999), "Большое сильное псевдопростое");
            True(test.IsProbablyPrime(65537, 0.5), "Минимальная вероятность");
            True(test.IsProbablyPrime(65537, Math.BitDecrement(1.0)), "Максимальная double-вероятность");
        }
        var fermat = tests[0];
        True(fermat.PassesRound(561, 2), "561 проходит чистый раунд Ферма");
        True(!tests[2].PassesRound(561, 2), "561 не проходит раунд Миллера-Рабина");
        True(tests[2].PassesRound(2047, 2), "2047 - сильное псевдопростое по основанию 2");
        True(!tests[2].PassesRound(2047, 3), "2047: основание 3 обнаруживает составность");
        Equal(10, tests[1].RequiredRounds(0.999), "Раунды Соловея-Штрассена");
        Equal(5, tests[2].RequiredRounds(0.999), "Раунды Миллера-Рабина");
        var random = Seeded(9);
        for (int bits = 2; bits <= 257; bits++)
        {
            var n = random.OddWithBitLength(bits);
            True(!n.IsEven && NumberTheory.BitLength(n) == bits, "Точная битовая длина");
            var sample = random.Below(n);
            True(sample >= 0 && sample < n, "Границы rejection sampling");
        }
        // Force one rejected sample (15), then accepted sample (9) for upper bound 10.
        Equal(9, new RandomIntegers(new SequenceBytes(15, 9)).Below(10), "Отбрасывание смещённых значений");
        Console.WriteLine("2.2: три теста простоты, псевдопростые, числа Кармайкла: OK");
    }

    private static void Rsa()
    {
        var pub = new RsaPublicKey(3233, 17);
        var priv = new RsaPrivateKey(3233, 2753);
        Equal(2790, RsaService.Encrypt(65, pub), "Известный RSA-вектор");
        for (int m = 0; m < 3233; m++) Equal(m, RsaService.Decrypt(RsaService.Encrypt(m, pub), priv), "Все остатки, включая некопростые");
        Throws<ArgumentOutOfRangeException>(() => RsaService.Encrypt(-1, pub));
        Throws<ArgumentOutOfRangeException>(() => RsaService.Encrypt(3233, pub));
        Throws<ArgumentOutOfRangeException>(() => RsaService.Decrypt(3233, priv));
        Throws<ArgumentOutOfRangeException>(() => new RsaService.KeyGenerator((RsaService.PrimalityKind)99, 0.99, 32));
        Throws<ArgumentOutOfRangeException>(() => new RsaService.KeyGenerator(RsaService.PrimalityKind.MillerRabin, 1, 32));
        Throws<ArgumentOutOfRangeException>(() => new RsaService.KeyGenerator(RsaService.PrimalityKind.MillerRabin, 0.99, 8));
        foreach (var kind in Enum.GetValues<RsaService.PrimalityKind>())
        {
            var service = new RsaService(kind, 0.99, 32, Seeded(100 + (int)kind));
            CheckProtected(service.Keys, service.Generator);
            var bytesRandom = new Random(71);
            for (int length = 0; length <= 100; length++)
            {
                var input = new byte[length];
                bytesRandom.NextBytes(input);
                if (length > 0) input[0] = input[^1] = 0;
                var encrypted = service.Encrypt(input);
                True(input.SequenceEqual(service.Decrypt(encrypted)), "Байтовые блоки и ведущие/концевые нули");
            }
            byte[] allBytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
            True(service.Decrypt(service.Encrypt(allBytes)).SequenceEqual(allBytes), "Все значения байтов");
            var zeroBytes = new byte[40];
            True(service.Decrypt(service.Encrypt(zeroBytes)).SequenceEqual(zeroBytes), "Полностью нулевые блоки");
            var packet = service.Encrypt(new byte[] { 1, 0, 0 });
            Throws<FormatException>(() => service.Decrypt(packet[..^1]));
            var malformed = packet.ToArray(); malformed[0] = 0;
            Throws<FormatException>(() => service.Decrypt(malformed));
            var badLength = packet.ToArray(); badLength[11] = 0xff;
            Throws<FormatException>(() => service.Decrypt(badLength));
            var old = service.Keys;
            service.RegenerateKeys();
            True(old.PublicKey.N != service.Keys.PublicKey.N, "Повторная генерация");
            CheckProtected(service.Keys, service.Generator);
            True(RsaService.DecryptBytes(packet, old.PrivateKey).SequenceEqual(new byte[] { 1, 0, 0 }), "Сохранённый старый ключ");
            using var cancel = new CancellationTokenSource(); cancel.Cancel();
            Throws<OperationCanceledException>(() => service.RegenerateKeys(cancel.Token));
            True(service.Keys.PublicKey.N != old.PublicKey.N, "Отмена сохраняет текущий ключ");
        }
        var small = new RsaService.KeyGenerator(RsaService.PrimalityKind.MillerRabin, 0.5, 16, Seeded(88));
        CheckProtected(small.Generate(), small);
        Console.WriteLine("2.3: RSA-вектор, все остатки, байтовый формат, генерация и защита: OK");
    }

    private static void Attacks()
    {
        var known = WienerAttack.Recover(new(90581, 17993));
        True(known.Success, "Известный уязвимый ключ");
        Equal(5, known.D!.Value, "Известная d");
        Equal(89964, known.Phi!.Value, "Известная phi");
        Equal(239, known.P!.Value, "Известная p");
        Equal(379, known.Q!.Value, "Известная q");
        var fractions = WienerAttack.Expand(17993, 90581).ToArray();
        Equal(17993, fractions[^1].Numerator, "Последняя подходящая дробь: числитель");
        Equal(90581, fractions[^1].Denominator, "Последняя подходящая дробь: знаменатель");
        for (int i = 1; i < fractions.Length; i++)
            Equal(1, NumberTheory.Abs(fractions[i].Numerator * fractions[i - 1].Denominator - fractions[i - 1].Numerator * fractions[i].Denominator), "Определитель подходящих дробей");
        foreach (int bits in new[] { 16, 32, 64 })
        {
            var generator = new VulnerableRsaKeyGenerator(bits, random: Seeded(bits));
            for (int i = 0; i < 4; i++)
            {
                var keys = generator.Generate();
                True(keys.P < keys.Q && keys.Q < 2 * keys.P, "Баланс простых");
                True(NumberTheory.Pow(3 * keys.PrivateKey.D, 4) < keys.PublicKey.N, "Строгая граница Винера");
                var result = WienerAttack.Recover(keys.PublicKey);
                True(result.Success, "Восстановление уязвимого ключа");
                Equal(keys.PrivateKey.D, result.D!.Value, "Восстановленная d");
                Equal(keys.Phi, result.Phi!.Value, "Восстановленная phi");
                var c = RsaService.Encrypt(12345, keys.PublicKey);
                Equal(12345, RsaService.Decrypt(c, new(keys.PublicKey.N, result.D.Value)), "Расшифровка после атаки");
            }
        }
        Equal(0, RsaService.KeyGenerator.FermatSteps(1009, 1013), "Близкие множители взламываются сразу");
        Console.WriteLine("2.4: известный вектор Винера и 12 сгенерированных уязвимых пар: OK");
    }

    private static void CheckProtected(RsaKeyPair keys, RsaService.KeyGenerator generator)
    {
        Equal(keys.PublicKey.N, keys.P * keys.Q, "n = pq");
        Equal(1, keys.PublicKey.E * keys.PrivateKey.D % keys.Phi, "ed = 1 mod phi");
        Equal(generator.PrimeBits, NumberTheory.BitLength(keys.P), "Битовая длина p");
        Equal(generator.PrimeBits, NumberTheory.BitLength(keys.Q), "Битовая длина q");
        True(NumberTheory.Abs(keys.P - keys.Q) >= (BigInteger.One << (generator.PrimeBits - 3)), "Расстояние между множителями");
        True(RsaService.KeyGenerator.FermatSteps(keys.P, keys.Q) >= generator.MinimumFermatSteps, "Число шагов Ферма");
        True(NumberTheory.Pow(keys.PrivateKey.D, 4) > keys.PublicKey.N, "Большая d");
        True(!WienerAttack.Recover(keys.PublicKey).Success, "Атака Винера не восстанавливает защищённый ключ");
    }

    private static void CheckSqrt(BigInteger n)
    {
        var r = NumberTheory.IntegerSqrt(n);
        True(r * r <= n && (r + 1) * (r + 1) > n, "Целочисленный корень");
    }

    private static bool TrialPrime(int n)
    {
        if (n < 2) return false;
        for (int d = 2; d * d <= n; d++) if (n % d == 0) return false;
        return true;
    }

    private static int SlowModPow(int a, int e, int m)
    {
        int result = 1 % m;
        for (int i = 0; i < e; i++) result = (result * a % m + m) % m;
        return result;
    }

    private static RandomIntegers Seeded(int seed) => new(new SeededBytes(seed));
    private sealed class SeededBytes(int seed) : IRandomBytes
    {
        private readonly Random random = new(seed);
        public void Fill(Span<byte> bytes) => random.NextBytes(bytes);
    }
    private sealed class SequenceBytes(params byte[] values) : IRandomBytes
    {
        private int index;
        public void Fill(Span<byte> bytes) { foreach (ref byte b in bytes) b = values[index++]; }
    }

    private static void Equal(BigInteger expected, BigInteger actual, string name) =>
        True(expected == actual, $"{name}: ожидалось {expected}, получено {actual}");
    private static void True(bool condition, string name)
    {
        count++;
        if (!condition) throw new InvalidOperationException(name);
    }
    private static void Throws<T>(Action action) where T : Exception
    {
        count++;
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Ожидалось исключение {typeof(T).Name}.");
    }
}
