using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vault.Crypto;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;
string home = Environment.GetEnvironmentVariable("VAULT_HOME") ??
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MaiVault34");
string certFile = Path.Combine(home, "localhost.cer");
var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
    cert != null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0 &&
    cert.NotBefore <= DateTime.Now && cert.NotAfter >= DateTime.Now &&
    File.Exists(certFile) && cert.RawData.AsSpan().SequenceEqual(File.ReadAllBytes(certFile));
using var api = new HttpClient(handler)
{
    BaseAddress = new Uri("https://localhost:" + (Environment.GetEnvironmentVariable("VAULT_PORT") ?? "7340")),
    Timeout = TimeSpan.FromMinutes(10)
};
Console.WriteLine("Файловое хранилище МАИ · вариант 34");
while (true)
{
    bool signedIn = api.DefaultRequestHeaders.Authorization != null;
    Console.WriteLine(signedIn ? "\n1 Список   2 Загрузить   3 Скачать   4 Удалить   5 Выйти из аккаунта   0 Закрыть"
        : "\n1 Регистрация   2 Вход   0 Закрыть");
    try
    {
        string choice = Ask("Действие");
        if (choice == "0") break;
        if (!signedIn)
        {
            if (choice is not ("1" or "2")) { Console.WriteLine("Выберите действие из меню."); continue; }
            var body = new { login = Ask("Логин"), password = Password() };
            using var response = await api.PostAsJsonAsync(choice == "1" ? "/register" : "/login", body);
            await Check(response);
            if (choice == "1") Console.WriteLine("Регистрация выполнена.");
            else
            {
                var session = await response.Content.ReadFromJsonAsync<Session>();
                api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session!.Token);
                Console.WriteLine("Вход выполнен.");
            }
            continue;
        }

        switch (choice)
        {
            case "1": await ListFiles(); break;
            case "2": await Upload(); break;
            case "3": await Download(); break;
            case "4":
                var selected = await SelectFile();
                if (selected is null || !Ask("Удалить " + selected.Path + "? Введите да").Equals("да", StringComparison.OrdinalIgnoreCase)) break;
                using (var response = await api.DeleteAsync("/files/" + selected.Id)) await Check(response);
                Console.WriteLine("Файл удалён.");
                break;
            case "5": api.DefaultRequestHeaders.Authorization = null; break;
            default: Console.WriteLine("Выберите действие из меню."); break;
        }
    }
    catch (EndOfStreamException) { break; }
    catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException
        or CryptographicException or ArgumentException or OperationCanceledException or JsonException or NotSupportedException or InvalidDataException)
    {
        Console.WriteLine(e is HttpRequestException ? "Нет связи с сервером. Проверьте, запущен ли сервер и совпадает ли порт." : "Ошибка: " + e.Message);
    }
}

async Task Check(HttpResponseMessage response)
{
    if (response.IsSuccessStatusCode) return;
    if (response.StatusCode == HttpStatusCode.Unauthorized)
    {
        api.DefaultRequestHeaders.Authorization = null;
        throw new InvalidDataException("Проверьте логин и пароль или войдите повторно.");
    }
    if (response.StatusCode == HttpStatusCode.NotFound) throw new InvalidDataException("Файл не найден.");
    var message = await response.Content.ReadAsStringAsync();
    if (message.StartsWith('"')) message = JsonSerializer.Deserialize<string>(message) ?? "";
    throw new InvalidDataException($"Сервер вернул {(int)response.StatusCode}. {message}");
}

async Task<Entry[]> ListFiles()
{
    using var response = await api.GetAsync("/files");
    await Check(response);
    var entries = await response.Content.ReadFromJsonAsync<Entry[]>() ?? [];
    if (entries.Length == 0) Console.WriteLine("Хранилище пусто.");
    for (int i = 0; i < entries.Length; i++)
        Console.WriteLine($"{i + 1}. {entries[i].Path}  ({entries[i].Size} байт на сервере)");
    return entries;
}

async Task<Entry?> SelectFile()
{
    var entries = await ListFiles();
    if (entries.Length == 0) return null;
    if (!int.TryParse(Ask("Номер файла"), out var n) || n < 1 || n > entries.Length)
        throw new InvalidDataException("Выберите номер из списка.");
    return entries[n - 1];
}

async Task Upload()
{
    var source = LocalPath("Локальный файл");
    string remote = Ask("Путь в хранилище (Enter — /" + Path.GetFileName(source) + ")");
    if (remote.Length == 0) remote = "/" + Path.GetFileName(source);
    Algorithm algorithm = Ask("Шифр (1 RC6, 2 Serpent)") switch
    {
        "1" => Algorithm.RC6, "2" => Algorithm.Serpent,
        _ => throw new InvalidDataException("Нужен алгоритм 1 или 2.")
    };
    FileCipherMode mode = Ask("Режим (1 CBC, 2 CTR)") switch
    {
        "1" => FileCipherMode.Cbc, "2" => FileCipherMode.Ctr,
        _ => throw new InvalidDataException("Нужен режим 1 или 2.")
    };
    using var input = File.OpenRead(source);
    Console.WriteLine("Выберите существующий ключ или укажите путь для создания нового.");
    string keyPath = LocalPath("Файл ключа");
    if (string.Equals(keyPath, source, StringComparison.OrdinalIgnoreCase))
        throw new InvalidDataException("Нужны разные пути для файла и его ключа.");
    if (!File.Exists(keyPath))
    {
        if (!Ask("Создать новый ключ? Введите да").Equals("да", StringComparison.OrdinalIgnoreCase)) return;
        using var newKey = new FileStream(keyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await newKey.WriteAsync(RandomNumberGenerator.GetBytes(32));
        Console.WriteLine("Ключ создан. Сохраните его для скачивания.");
    }
    byte[] key = await ReadKey(keyPath);
    using var container = TempStream();
    try { await FileEnvelope.EncryptAsync(input, container, algorithm, mode, key); }
    finally { CryptographicOperations.ZeroMemory(key); }
    container.Position = 0;
    using var content = new StreamContent(container);
    content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
    using var response = await api.PostAsync("/files?path=" + Uri.EscapeDataString(remote), content);
    await Check(response);
    Console.WriteLine("Файл загружен. Алгоритм " + algorithm + ", режим " + mode.ToString().ToUpperInvariant() + ".");
}

async Task Download()
{
    var selected = await SelectFile();
    if (selected == null) return;
    string keyPath = LocalPath("Файл ключа");
    string target = LocalPath("Сохранить результат в новый файл");
    if (File.Exists(target)) throw new IOException("Файл назначения уже существует.");
    using var request = new HttpRequestMessage(HttpMethod.Get, "/files/" + selected.Id);
    using var response = await api.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
    await Check(response);
    using var container = TempStream();
    await response.Content.CopyToAsync(container);
    string temporary = Path.Combine(Path.GetDirectoryName(target)!, Guid.NewGuid().ToString("N") + ".tmp");
    byte[] key = await ReadKey(keyPath);
    try
    {
        await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            await FileEnvelope.DecryptAsync(container, output, key);
        File.Move(temporary, target);
        Console.WriteLine("Файл расшифрован и сохранён.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
        if (File.Exists(temporary)) File.Delete(temporary);
    }
}

static async Task<byte[]> ReadKey(string path)
{
    using var stream = File.OpenRead(path);
    if (stream.Length != 32) throw new InvalidDataException("Файл ключа должен содержать ровно 32 байта.");
    var key = new byte[32];
    await stream.ReadExactlyAsync(key);
    return key;
}
static FileStream TempStream() => new(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")),
    FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);

static string Ask(string prompt)
{
    Console.Write(prompt + "> ");
    return Console.ReadLine()?.Trim() ?? throw new EndOfStreamException();
}
static string LocalPath(string prompt)
{
    string path = Ask(prompt).Trim('"');
    if (path.Length == 0) throw new InvalidDataException("Введите путь к файлу.");
    return Path.GetFullPath(path);
}
static string Password()
{
    Console.Write("Пароль> ");
    if (Console.IsInputRedirected) return Console.ReadLine() ?? throw new EndOfStreamException();
    var text = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(true);
        if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return text.ToString(); }
        if (key.Key == ConsoleKey.Backspace && text.Length > 0) text.Length--;
        if (!char.IsControl(key.KeyChar)) text.Append(key.KeyChar);
    }
}
record Session(string Token);
record Entry(string Id, string Path, long Size);
