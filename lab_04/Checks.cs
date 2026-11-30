using System.Numerics;
using CryptoLab3;

namespace CryptoLab4;

internal static class Checks
{
    private static void Require(bool ok, string test)
    {
        if (!ok) throw new InvalidOperationException($"Проверка не пройдена: {test}");
    }

    public static void Run()
    {
        // Independent definition: count the units, then find each unit's order by multiplication.
        for (int n = 2; n <= 180; n++)
        {
            var units = Enumerable.Range(1, n - 1).Where(x => BigInteger.GreatestCommonDivisor(x, n) == 1).ToArray();
            var expected = new List<BigInteger>();
            foreach (int x in units)
            {
                int pow = 1, order = 0;
                do { pow = pow * x % n; order++; } while (pow != 1);
                if (order == units.Length) expected.Add(x);
            }
            Require(PrimitiveRoots.Enumerate(n).SequenceEqual(expected), $"корни для {n}");
        }
        Require(!PrimitiveRoots.Enumerate(BigInteger.One << 80).Any(), "нециклическая группа большого модуля");
        var large = PrimitiveRoots.Enumerate(100_003).ToHashSet();
        Require(large.Count == 28_560 && large.All(x => new[] { 2, 3, 7, 2381 }.All(
            q => BigInteger.ModPow(x, 100_002 / q, 100_003) != 1)), "простой модуль вне демонстрационного диапазона");

        var file = Path.Combine(Path.GetTempPath(), $"lab04-{Guid.NewGuid():N}.zip");
        try
        {
            RootArchive.Write(file, 1001);
            foreach (int n in new[] { 2, 9, 15, 997, 999, 1000, 1001 })
                Require(PrimitiveRoots.Members(RootArchive.Read(file, n), n).Select(x => (BigInteger)x)
                    .SequenceEqual(PrimitiveRoots.Enumerate(n)), $"чтение архива для {n}");
        }
        finally { File.Delete(file); }

        var aes = new RijndaelCipher();
        aes.SetKey(Convert.FromHexString("000102030405060708090A0B0C0D0E0F"));
        var block = new byte[16];
        aes.EncryptBlock(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"), block);
        Require(Convert.ToHexString(block) == "69C4E0D86A7B0430D8CDB78070B4C55A", "Rijndael-128, FIPS 197");
        var key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
        var msg = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172A");
        Require(Convert.ToHexString(Cmac.Compute(key, [])) == "BB1D6929E95937287FA37D129B756746", "CMAC, пустой блок");
        Require(Convert.ToHexString(Cmac.Compute(key, msg)) == "070A16B46B4D4144F79BDD9DD04A287C", "CMAC, полный блок");
        var variableKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0FEDCB");
        var message = Convert.FromHexString("000102030405060708090A0B0C0D0E0F10111213");
        Require(Convert.ToHexString(Cmac.Compute(Cmac.Compute(new byte[16], variableKey), message))
            == "84A348A4A45D235BABFFFC0D2B4DA09A", "PRF, RFC 4615");

        Require(DiffieHellman.P.GetBitLength() == 2048, "размер группы");
        Require(DiffieHellman.Shared(DiffieHellman.PublicValue(7), 11) == BigInteger.One << 77, "общий секрет");
        foreach (var invalid in new BigInteger[] { 0, 1, DiffieHellman.P - 2, DiffieHellman.P - 1, DiffieHellman.P })
        {
            try { DiffieHellman.Shared(invalid, 3); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("Принято открытое значение вне подгруппы.");
        }
        var keys = DiffieHellman.Keys(128);
        Require(keys.Des.Length == 8 && keys.Des.All(b => BitOperations.PopCount(b) % 2 == 1), "нечётность DES");
        Require(keys.Rijndael.Length == 16, "длина ключа Rijndael");
        Console.WriteLine("Корни, чтение архива, тестовые векторы шифра и CMAC, параметры DH и форматы ключей — OK.");
    }
}
