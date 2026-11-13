# Основы криптографии

- [Работа №1 на C#](lab_01/README.md)
- [Работа №2 на C#: теория чисел, RSA и атака Винера](lab_02/README.md)

Для запуска проверок C# нужен .NET 8:

```bash
dotnet run --project lab_01/Demo/CryptoLab.Demo.csproj
dotnet run --project lab_02/Demo/CryptoLab2.Demo.csproj -p:UseSharedCompilation=false
```

Только автоматические проверки второй работы:

```bash
dotnet run --project lab_02/Demo/CryptoLab2.Demo.csproj -p:UseSharedCompilation=false -- --test
```
