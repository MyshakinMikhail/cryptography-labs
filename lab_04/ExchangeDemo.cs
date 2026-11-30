using System.Diagnostics;
using System.Numerics;
using System.Reflection;

namespace CryptoLab4;

internal static class ExchangeDemo
{
    private static string Encode(BigInteger value) =>
        Convert.ToHexString(value.ToByteArray(isUnsigned: true, isBigEndian: true));

    private static BigInteger Decode(string? line)
    {
        if (line is null || line.Length is < 2 or > 512 || line.Length % 2 != 0)
            throw new InvalidDataException("Ожидалось открытое значение группы MODP 2048.");
        return new BigInteger(Convert.FromHexString(line), isUnsigned: true, isBigEndian: true);
    }

    public static void RunBob()
    {
        var aPublic = Decode(Console.ReadLine());
        var b = DiffieHellman.NewExponent();
        Console.WriteLine(Encode(DiffieHellman.PublicValue(b)));
        var blocks = DiffieHellman.CheckBlocks(DiffieHellman.Shared(aPublic, b));
        Console.WriteLine(blocks.Des);
        Console.WriteLine(blocks.Rijndael);
    }

    public static async Task RunAlice()
    {
        string host = Environment.ProcessPath ?? throw new IOException("Не найден исполняемый файл.");
        var start = new ProcessStartInfo(host)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true,
            UseShellExecute = false, CreateNoWindow = true
        };
        if (Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        start.ArgumentList.Add("peer");

        var a = DiffieHellman.NewExponent();
        string aPublic = Encode(DiffieHellman.PublicValue(a));
        using var bob = Process.Start(start) ?? throw new IOException("Не удалось запустить Боба.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await bob.StandardInput.WriteLineAsync(aPublic);
            bob.StandardInput.Close();
            var bPublic = Decode(await bob.StandardOutput.ReadLineAsync(timeout.Token));
            var blocks = DiffieHellman.CheckBlocks(DiffieHellman.Shared(bPublic, a));
            var des = await bob.StandardOutput.ReadLineAsync(timeout.Token);
            var rijndael = await bob.StandardOutput.ReadLineAsync(timeout.Token);
            await bob.WaitForExitAsync(timeout.Token);
            if (bob.ExitCode != 0 || blocks.Des != des || blocks.Rijndael != rijndael)
                throw new InvalidDataException("Участники получили разные контрольные блоки.");

            Console.WriteLine($"MODP 2048, g=2. Алиса PID {Environment.ProcessId}, Боб PID {bob.Id}.");
            string bHex = Encode(bPublic);
            Console.WriteLine($"Открытые значения (hex, начало): A={aPublic[..Math.Min(16, aPublic.Length)]}…, " +
                              $"B={bHex[..Math.Min(16, bHex.Length)]}…");
            Console.WriteLine("Шифр           Алиса                             Боб");
            Console.WriteLine($"DES            {blocks.Des,-32}  {des}");
            Console.WriteLine($"Rijndael-128    {blocks.Rijndael}  {rijndael}");
            Console.WriteLine("Контрольные блоки совпали для обоих ключей.");
        }
        finally
        {
            if (!bob.HasExited) bob.Kill();
        }
    }
}
