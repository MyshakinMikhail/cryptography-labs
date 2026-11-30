using System.Text;
using CryptoLab3.Demo;

Console.OutputEncoding = Encoding.UTF8;
if (args is not ([] or ["--test"] or ["--output", _]))
{
    Console.Error.WriteLine("Использование: CryptoLab3.Demo [--test | --output <каталог>]");
    return 2;
}
await Checks.Run();
if (args is not ["--test"])
    await Demonstrations.Run(args.Length == 2 ? args[1] : Path.GetTempPath());
return 0;
