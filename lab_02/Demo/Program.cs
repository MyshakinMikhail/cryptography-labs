using System.Numerics;
using System.Text;
using System.Text.Json;
using CryptoLab2;

try
{
    int bits = 128;
    string output = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../demo-artifacts"));
    var files = new List<string>();
    bool testOnly = false;
    for (int i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--test": testOnly = true; break;
            case "--bits" when i + 1 < args.Length: bits = int.Parse(args[++i]); break;
            case "--output" when i + 1 < args.Length: output = Path.GetFullPath(args[++i]); break;
            case "--file" when i + 1 < args.Length: files.Add(Path.GetFullPath(args[++i])); break;
            case "--help":
                Console.WriteLine("dotnet run --project Demo/CryptoLab2.Demo.csproj -- [--test] [--bits 128] [--output PATH] [--file PATH]...");
                return;
            default: throw new ArgumentException($"Неизвестный или неполный параметр: {args[i]}");
        }
    }
    if (bits < 16 || bits > 4096) throw new ArgumentOutOfRangeException(nameof(bits), "Ожидается 16..4096 бит на множитель.");
    Checks.Run();
    if (!testOnly) RunDemo(output, bits, files);
}
catch (Exception error)
{
    Console.Error.WriteLine($"Ошибка: {error.Message}");
    Environment.ExitCode = 1;
}

static void RunDemo(string output, int bits, IReadOnlyList<string> files)
{
    var log = new StringBuilder();
    void Log(string text) { Console.WriteLine(text); log.AppendLine(text); }
    Directory.CreateDirectory(output);
    Log("Лабораторная №2. Основы криптографии. C# / .NET 8");
    Log("\n2.1. Теоретико-числовой сервис");
    var bezout = NumberTheory.ExtendedGcd(240, 46);
    Log($"gcd(240,46) = {NumberTheory.Gcd(240, 46)}; binary gcd = {NumberTheory.BinaryGcd(240, 46)}");
    Log($"Безу: 240 * ({bezout.X}) + 46 * ({bezout.Y}) = {bezout.Gcd}");
    Log($"Лежандр (5/11) = {NumberTheory.Legendre(5, 11)}; Якоби (1001/9907) = {NumberTheory.Jacobi(1001, 9907)}");
    Log($"4^13 mod 497 = {NumberTheory.ModPow(4, 13, 497)}");
    foreach (int n in new[] { 1, 8, 9, 36, 100, 561 })
        Log($"n={n}: phi (определение / разложение / DFT) = {NumberTheory.TotientByDefinition(n)} / {NumberTheory.TotientByFactorization(n)} / {NumberTheory.TotientByFourier(n)}; lambda = {NumberTheory.Carmichael(n)}");

    Log("\n2.2. Тесты простоты, минимальная вероятность 0.999999");
    PrimalityTest[] tests = [new FermatPrimalityTest(), new SolovayStrassenPrimalityTest(), new MillerRabinPrimalityTest()];
    foreach (var test in tests)
    {
        Log($"{test.GetType().Name}: основных раундов {test.RequiredRounds(0.999999)}");
        foreach (int n in new[] { 2, 17, 97, 561, 1105, 2047, 65537 })
            Log($"  {n}: {(test.IsProbablyPrime(n, 0.999999) ? "вероятно простое" : "составное")}");
    }
    Log($"Чистый раунд Ферма: 561 по основанию 2 проходит = {tests[0].PassesRound(561, 2)}.");
    Log("FermatPrimalityTest после раундов Ферма проверяет границу ошибки через Миллера-Рабина.");

    var samples = new List<(string Name, byte[] Data)>
    {
        ("message.txt", Encoding.UTF8.GetBytes("Лабораторная №2: RSA, цепные дроби и атака Винера.\0\0")),
        ("all-bytes.bin", Enumerable.Range(0, 256).Select(x => (byte)x).ToArray()),
        ("empty.bin", []),
        ("zeros.bin", new byte[100])
    };
    for (int i = 0; i < files.Count; i++) samples.Add(($"user-{i + 1}-{Path.GetFileName(files[i])}", File.ReadAllBytes(files[i])));
    var reports = new List<object>();
    foreach (var kind in Enum.GetValues<RsaService.PrimalityKind>())
    {
        Log($"\n2.3. RSA: {kind}, {bits} бит на p и q");
        var rsa = new RsaService(kind, 0.999999, bits);
        var keys = rsa.Keys;
        var folder = Path.Combine(output, kind.ToString());
        Directory.CreateDirectory(folder);
        Log($"n = {keys.PublicKey.N}\ne = {keys.PublicKey.E}\nd = {keys.PrivateKey.D}");
        var fermatSteps = RsaService.KeyGenerator.FermatSteps(keys.P, keys.Q);
        Log($"Шагов Ферма до факторизации: {fermatSteps}, минимум: {rsa.Generator.MinimumFermatSteps}");
        bool wienerSuccess = WienerAttack.Recover(keys.PublicKey).Success;
        Log($"Атака Винера успешна: {wienerSuccess}");
        var sampleReports = new List<object>();
        foreach (var (name, input) in samples)
        {
            var encrypted = rsa.Encrypt(input);
            var restored = rsa.Decrypt(encrypted);
            bool equal = input.SequenceEqual(restored);
            if (!equal) throw new InvalidOperationException("Файл не восстановлен: " + name);
            File.WriteAllBytes(Path.Combine(folder, name), input);
            File.WriteAllBytes(Path.Combine(folder, name + ".enc"), encrypted);
            File.WriteAllBytes(Path.Combine(folder, name + ".restored"), restored);
            Log($"  {name}: {input.Length} -> {encrypted.Length} -> {restored.Length} байт, совпадение: {equal}");
            sampleReports.Add(new { name, originalBytes = input.Length, encryptedBytes = encrypted.Length, restoredEqualsOriginal = equal });
        }
        rsa.RegenerateKeys();
        Log($"Повторная генерация: новый модуль отличается = {rsa.Keys.PublicKey.N != keys.PublicKey.N}");
        reports.Add(new
        {
            test = kind.ToString(), primeBits = bits, requestedProbability = rsa.Generator.MinimumProbability,
            effectiveProbability = rsa.Generator.EffectiveProbability,
            key = Describe(keys), fermatSteps = fermatSteps.ToString(),
            minimumFermatSteps = rsa.Generator.MinimumFermatSteps.ToString(), wienerSuccess, samples = sampleReports
        });
    }

    Log("\n2.4. Атака Винера");
    var attacks = new List<object>();
    var vulnerable = new VulnerableRsaKeyGenerator(bits);
    for (int i = 0; i < 3; i++)
    {
        var keys = vulnerable.Generate();
        var result = WienerAttack.Recover(keys.PublicKey);
        if (!result.Success || result.D != keys.PrivateKey.D || result.Phi != keys.Phi)
            throw new InvalidOperationException("Атака не восстановила уязвимый ключ.");
        var ciphertext = RsaService.Encrypt(12345, keys.PublicKey);
        var restored = RsaService.Decrypt(ciphertext, new(keys.PublicKey.N, result.D.Value));
        Log($"Пара {i + 1}: n = {keys.PublicKey.N}, e = {keys.PublicKey.E}");
        Log($"  найдено d = {result.D}; phi(n) = {result.Phi}; p = {result.P}; q = {result.Q}");
        Log($"  проверенные подходящие дроби e/n (k/d): {string.Join(", ", result.Convergents.Select(c => $"{c.Numerator}/{c.Denominator}"))}");
        Log($"  сообщение 12345 -> {ciphertext} -> {restored}");
        if (restored != 12345) throw new InvalidOperationException("Ошибка расшифровки найденным ключом.");
        attacks.Add(new
        {
            key = Describe(keys), recoveredD = result.D.ToString(), recoveredPhi = result.Phi.ToString(),
            convergents = result.Convergents.Select(c => new { k = c.Numerator.ToString(), d = c.Denominator.ToString() }),
            restoredMessage = restored.ToString()
        });
    }
    var report = new { note = "Учебные ключи и textbook RSA без OAEP. Все длинные числа записаны десятичными строками.", rsa = reports, wienerAttacks = attacks };
    File.WriteAllText(Path.Combine(output, "results.json"), JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
    File.WriteAllText(Path.Combine(output, "run.txt"), log.ToString(), Encoding.UTF8);
    Console.WriteLine($"Результаты: {output}");
}

static object Describe(RsaKeyPair keys) => new
{
    n = keys.PublicKey.N.ToString(), e = keys.PublicKey.E.ToString(), d = keys.PrivateKey.D.ToString(),
    p = keys.P.ToString(), q = keys.Q.ToString(), phi = keys.Phi.ToString()
};
