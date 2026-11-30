# Основы криптографии

- [Работа №1 на C#](lab_01/README.md)
- [Работа №2 на C#: теория чисел, RSA и атака Винера](lab_02/README.md)
- [Работа №3 на C# — конечные поля и шифр Rijndael](lab_03/README.md)
- [Работа №4 на C# — первообразные корни и обмен Диффи–Хеллмана](lab_04/README.md)
- [Курсовой проект №34 на C# и .NET 10 — хранилище с RC6 и Serpent](coursework_34/README.md)

Для запуска проверок лабораторных работ нужен .NET 8:

```bash
dotnet run --project lab_01/Demo/CryptoLab.Demo.csproj
dotnet run --project lab_02/Demo/CryptoLab2.Demo.csproj -p:UseSharedCompilation=false
dotnet run --project lab_03/Demo/CryptoLab3.Demo.csproj
dotnet run -c Release --project lab_04 -- --test
```

Только автоматические проверки второй работы:

```bash
dotnet run --project lab_02/Demo/CryptoLab2.Demo.csproj -p:UseSharedCompilation=false -- --test
```
