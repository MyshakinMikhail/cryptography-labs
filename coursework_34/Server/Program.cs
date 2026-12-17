using Vault.Crypto;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Vault.Server;
using static Vault.Server.Store;

var builder = WebApplication.CreateBuilder(args);
var home = Environment.GetEnvironmentVariable("VAULT_HOME") ??
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MaiVault34");
Directory.CreateDirectory(home);
using var processLock = new FileStream(Path.Combine(home, "server.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
using var certificates = new X509Store(StoreName.My, StoreLocation.CurrentUser);
certificates.Open(OpenFlags.ReadOnly);
using var certificate = certificates.Certificates
    .Where(c => c.HasPrivateKey && c.NotBefore <= DateTime.Now && c.NotAfter > DateTime.Now &&
                c.Extensions.Any(e => e.Oid?.Value == "1.3.6.1.4.1.311.84.1.1"))
    .OrderByDescending(c => c.NotAfter).FirstOrDefault()
    ?? throw new InvalidOperationException("Создайте сертификат командой dotnet dev-certs https.");
File.WriteAllBytes(Path.Combine(home, "localhost.cer"), certificate.Export(X509ContentType.Cert));
int port = int.Parse(Environment.GetEnvironmentVariable("VAULT_PORT") ?? "7340");
builder.WebHost.ConfigureKestrel(k =>
{
    k.Limits.MaxRequestBodySize = 256L * 1024 * 1024;
    k.ListenLocalhost(port, listen => listen.UseHttps(certificate));
});
var app = builder.Build();
var store = new Store(home);
var hasher = new PasswordHasher<string>();

app.MapPost("/register", (Credentials body) =>
{
    if (string.IsNullOrWhiteSpace(body.Login) || body.Login.Length > 64 ||
        string.IsNullOrEmpty(body.Password) || body.Password.Length is < 8 or > 256)
        return Results.BadRequest("Введите логин до 64 знаков и пароль от 8 до 256 знаков.");
    string login = body.Login.Trim();
    using var db = store.Connect();
    using var cmd = Command(db, "INSERT INTO users(login,hash) VALUES($l,$h) ON CONFLICT(login) DO NOTHING",
        ("$l", login), ("$h", hasher.HashPassword(login, body.Password)));
    return cmd.ExecuteNonQuery() == 1 ? Results.StatusCode(201) : Results.Conflict("Логин занят.");
});

app.MapPost("/login", (Credentials body) =>
{
    if (string.IsNullOrWhiteSpace(body.Login) || string.IsNullOrEmpty(body.Password) ||
        body.Login.Length > 64 || body.Password.Length > 256) return Results.Unauthorized();
    string login = body.Login.Trim();
    using var db = store.Connect();
    using var query = Command(db, "SELECT id, hash FROM users WHERE login=$l", ("$l", login));
    using var user = query.ExecuteReader();
    if (!user.Read() || hasher.VerifyHashedPassword(login, user.GetString(1), body.Password)
            == PasswordVerificationResult.Failed) return Results.Unauthorized();
    long owner = user.GetInt64(0);
    user.Close();
    string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    using var save = Command(db, """
        DELETE FROM sessions WHERE expires <= $now;
        INSERT INTO sessions VALUES($h,$o,$e);
        """, ("$now", now), ("$h", TokenHash(token)), ("$o", owner), ("$e", now + 3600));
    save.ExecuteNonQuery();
    return Results.Ok(new { token });
});

var files = app.MapGroup("/files");
files.AddEndpointFilter(async (context, next) =>
{
    var http = context.HttpContext;
    string auth = http.Request.Headers.Authorization.ToString();
    if (auth.Length != 71 || !auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return Results.Unauthorized();
    using var db = store.Connect();
    using var lookup = Command(db, "SELECT owner FROM sessions WHERE hash=$h AND expires > $now",
        ("$h", TokenHash(auth[7..])), ("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
    if (lookup.ExecuteScalar() is not long owner) return Results.Unauthorized();
    http.Items["owner"] = owner;
    return await next(context);
});
files.MapGet("", (HttpContext http) =>
{
    using var db = store.Connect();
    using var cmd = Command(db, "SELECT id,path,size FROM files WHERE owner=$o ORDER BY path", ("$o", Owner(http)));
    using var rows = cmd.ExecuteReader();
    var result = new List<object>();
    while (rows.Read()) result.Add(new { id = rows.GetString(0), path = rows.GetString(1), size = rows.GetInt64(2) });
    return Results.Ok(result);
});
files.MapPost("", async (HttpContext http, string path, CancellationToken ct) =>
{
    if (!ValidPath(path)) return Results.BadRequest("Укажите путь от корня хранилища, например /docs/report.pdf.");
    var id = Guid.NewGuid().ToString("N");
    string blob = store.Blob(id);
    bool saved = false;
    try
    {
        long size;
        await using (var output = new FileStream(blob, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, true))
        {
            await http.Request.Body.CopyToAsync(output, ct);
            size = output.Length;
            var prefix = new byte[FileEnvelope.PrefixSize];
            output.Position = 0;
            int read = await output.ReadAtLeastAsync(prefix, prefix.Length, false, ct);
            if (!FileEnvelope.HasValidLength(prefix.AsSpan(0, read), size))
                return Results.BadRequest("Неверный формат или длина контейнера.");
        }
        using var db = store.Connect();
        using var insert = Command(db, """
            INSERT INTO files VALUES($id,$o,$p,$s) ON CONFLICT(owner,path) DO NOTHING
            """, ("$id", id), ("$o", Owner(http)), ("$p", path), ("$s", size));
        saved = insert.ExecuteNonQuery() == 1;
        return saved ? Results.Created("/files/" + id, new { id, path, size }) : Results.Conflict("Путь уже занят.");
    }
    finally { if (!saved) File.Delete(blob); }
});
files.MapGet("/{id}", (HttpContext http, string id) =>
{
    using var db = store.Connect();
    using var query = Command(db, "SELECT id FROM files WHERE id=$id AND owner=$o", ("$id", id), ("$o", Owner(http)));
    if (query.ExecuteScalar() is not string stored) return Results.NotFound();
    try
    {
        var stream = new FileStream(store.Blob(stored), FileMode.Open, FileAccess.Read,
            FileShare.Read | FileShare.Delete, 65536, true);
        return Results.Stream(stream, "application/octet-stream");
    }
    catch (FileNotFoundException) { return Results.NotFound(); }
});
files.MapDelete("/{id}", (HttpContext http, string id) =>
{
    using var db = store.Connect();
    using var cmd = Command(db, "DELETE FROM files WHERE id=$id AND owner=$o RETURNING id", ("$id", id), ("$o", Owner(http)));
    if (cmd.ExecuteScalar() is not string stored) return Results.NotFound();
    File.Delete(store.Blob(stored));
    return Results.NoContent();
});
await app.RunAsync();

static long Owner(HttpContext http) => (long)http.Items["owner"]!;
static string TokenHash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));
static bool ValidPath(string path) => path.Length is > 1 and <= 512 && path[0] == '/' &&
    !path.Any(char.IsControl) && !path.Contains('\\') &&
    path[1..].Split('/').All(part => !string.IsNullOrWhiteSpace(part) && part != "." && part != "..");

record Credentials(string? Login, string? Password);
