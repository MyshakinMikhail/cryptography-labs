using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using Vault.Crypto;

internal static class ApiChecks
{
    public static async Task Run(string url, string certificatePath)
    {
        var pin = await File.ReadAllBytesAsync(certificatePath);
        using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
        handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            cert != null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0 &&
            cert.RawData.AsSpan().SequenceEqual(pin);
        using var api = new HttpClient(handler) { BaseAddress = new Uri(url) };
        string suffix = Guid.NewGuid().ToString("N");
        var alice = new { login = "alice" + suffix, password = Guid.NewGuid().ToString("N") };
        var bob = new { login = "bob" + suffix, password = Guid.NewGuid().ToString("N") };

        static async Task Expect(Task<HttpResponseMessage> call, HttpStatusCode status, string name)
        {
            using var response = await call;
            if (response.StatusCode != status) throw new Exception($"{name}: {(int)response.StatusCode} != {(int)status}");
            Console.WriteLine($"PASS {name} ({(int)status})");
        }
        async Task<string> Login(object account)
        {
            using var response = await api.PostAsJsonAsync("/login", account);
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<LoginReply>())!.Token;
        }

        await Expect(api.GetAsync("/files"), HttpStatusCode.Unauthorized, "no token");
        await Expect(api.PostAsJsonAsync("/register", alice), HttpStatusCode.Created, "register owner");
        await Expect(api.PostAsJsonAsync("/register", alice), HttpStatusCode.Conflict, "duplicate login");
        await Expect(api.PostAsJsonAsync("/login", new { alice.login, password = "incorrect" }), HttpStatusCode.Unauthorized, "wrong password");
        await Expect(api.PostAsJsonAsync("/register", bob), HttpStatusCode.Created, "register second user");
        var first = new AuthenticationHeaderValue("Bearer", await Login(alice));
        var second = new AuthenticationHeaderValue("Bearer", await Login(bob));
        api.DefaultRequestHeaders.Authorization = first;
        using var envelope = new MemoryStream();
        await FileEnvelope.EncryptAsync(new MemoryStream("Example"u8.ToArray()), envelope, Algorithm.RC6, FileCipherMode.Cbc, new byte[32]);
        byte[] bytes = envelope.ToArray();
        Task<HttpResponseMessage> Upload() => api.PostAsync("/files?path=%2Ftest.bin", new ByteArrayContent(bytes));
        using var created = await Upload();
        created.EnsureSuccessStatusCode();
        var file = (await created.Content.ReadFromJsonAsync<FileReply>())!;
        if (file.Size != bytes.Length || file.Path != "/test.bin") throw new Exception("Wrong upload metadata");
        Console.WriteLine("PASS upload metadata");
        await Expect(Upload(), HttpStatusCode.Conflict, "duplicate path");
        await Expect(api.PostAsync("/files?path=%2Flegacy.bin",
            new ByteArrayContent(Convert.FromBase64String(LegacyRc6))), HttpStatusCode.Created, "legacy container accepted");
        bytes[4] = 3;
        await Expect(Upload(), HttpStatusCode.BadRequest, "unknown container version");
        bytes[4] = 2;
        await Expect(api.PostAsync("/files?path=%2Fshort.bin",
            new ByteArrayContent(bytes[..^1])), HttpStatusCode.BadRequest, "truncated container upload");

        api.DefaultRequestHeaders.Authorization = second;
        if ((await api.GetFromJsonAsync<FileReply[]>("/files"))!.Length != 0) throw new Exception("Unexpected list");
        Console.WriteLine("PASS isolated listing");
        await Expect(api.GetAsync("/files/" + file.Id), HttpStatusCode.NotFound, "other owner download");
        await Expect(api.DeleteAsync("/files/" + file.Id), HttpStatusCode.NotFound, "other owner delete");
        api.DefaultRequestHeaders.Authorization = first;
        if (!(await api.GetByteArrayAsync("/files/" + file.Id)).SequenceEqual(bytes)) throw new Exception("Changed ciphertext");
        Console.WriteLine("PASS unchanged ciphertext");
        await Expect(api.DeleteAsync("/files/" + file.Id), HttpStatusCode.NoContent, "owner delete");
        await Expect(api.GetAsync("/files/" + file.Id), HttpStatusCode.NotFound, "deleted file");
    }

    internal const string LegacyRc6 = "TUFJNAEBE6kIJt/9TIS/fv5o1XdDOWp34dhR2hMPx4mxwXOLxaTi/++Gtzh07PNvnlSkpXasrIRU9egMM53kJCiCDEwsKDk8gv3QwwTAqyPsjOuEBiwh9Qg0IN8T2nHyaIu28Isj";

    private record LoginReply(string Token);
    private record FileReply(string Id, string Path, long Size);
}
