using System.Globalization;
using System.Numerics;
using System.Text;
using CryptoLab4;

Console.OutputEncoding = new UTF8Encoding(false);
const string help = """
    roots N            вывести все первообразные корни по модулю N
    range FILE.zip     вычислить и сохранить корни для всех N от 2 до 100000
    read FILE.zip N    вывести корни из готового архива
    dh                 запустить Алису и Боба и сверить ключи DES и Rijndael-128
    --test             выполнить автоматические проверки, включая обмен двух процессов
    Без аргументов программа показывает примеры корней и запускает обмен ключами.
    """;
try
{
    switch (args)
    {
        case []:
            foreach (int n in new[] { 2, 4, 8, 9, 14, 15, 17, 25, 50, 100_000 })
                Print(n, PrimitiveRoots.Enumerate(n));
            await ExchangeDemo.RunAlice();
            break;
        case ["roots", var modulus]:
            var nValue = BigInteger.Parse(modulus, CultureInfo.InvariantCulture);
            Print(nValue, PrimitiveRoots.Enumerate(nValue));
            break;
        case ["range", var path]:
            var result = RootArchive.Write(path, 100_000);
            Console.WriteLine($"Модули 2…100000. Проверено: 99999. С корнями: {result.ModuliWithRoots}. Всего корней: {result.Roots}.");
            Console.WriteLine(Path.GetFullPath(path));
            break;
        case ["read", var file, var number]:
            int index = int.Parse(number, CultureInfo.InvariantCulture);
            Print(index, PrimitiveRoots.Members(RootArchive.Read(file, index), index));
            break;
        case ["dh"]: await ExchangeDemo.RunAlice(); break;
        case ["peer"]: ExchangeDemo.RunBob(); break;
        case ["--test"]:
            Checks.Run();
            await ExchangeDemo.RunAlice();
            break;
        case ["--help"]: Console.WriteLine(help); break;
        default: Console.Error.WriteLine(help); return 2;
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

static void Print<T>(BigInteger n, IEnumerable<T> roots)
{
    using var it = roots.GetEnumerator();
    bool any = it.MoveNext();
    Console.Write($"n={n}: ");
    if (any)
    {
        Console.Write(it.Current);
        while (it.MoveNext()) { Console.Write(' '); Console.Write(it.Current); }
    }
    else Console.Write("корней нет");
    Console.WriteLine();
}
