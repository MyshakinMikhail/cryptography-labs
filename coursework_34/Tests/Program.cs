using System.Security.Cryptography;
using Vault.Crypto;

if (args is ["--api", var url, var certificate])
{
    await ApiChecks.Run(url, certificate);
    return;
}

static void Require(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    Console.WriteLine("PASS " + name);
}

static void KnownAnswer(IBlockCipher cipher, string plain, string encrypted, string name)
{
    var input = Convert.FromHexString(plain);
    var expected = Convert.FromHexString(encrypted);
    var output = new byte[16];
    cipher.EncryptBlock(input, output);
    Require(output.SequenceEqual(expected), name + " encrypt");
    cipher.DecryptBlock(expected, output);
    Require(output.SequenceEqual(input), name + " decrypt");
}
string zero = new('0', 32);
KnownAnswer(new RC6(new byte[32]), zero, "8F5FBD0510D15FA893FA3FDA6E857EC2", "RC6 zero");
KnownAnswer(new RC6(Convert.FromHexString("0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE")),
    "02132435465768798A9BACBDCEDFE0F1", "C8241816F0D7E48920AD16A1674E5D48", "RC6 nonzero");
KnownAnswer(new Serpent(Convert.FromHexString("80" + new string('0', 62))), zero,
    "A223AA1288463C0E2BE38EBD825616C0", "Serpent NESSIE #0");
KnownAnswer(new Serpent(Convert.FromHexString("40" + new string('0', 62))), zero,
    "EAE1D405570174DF7DF2F9966D509159", "Serpent NESSIE #1");

foreach (var algorithm in Enum.GetValues<Algorithm>())
{
    byte[] key = RandomNumberGenerator.GetBytes(32);
    foreach (int size in new[] { 0, 1, 15, 16, 17, 65535, 65536, 65537 })
    {
        var source = RandomNumberGenerator.GetBytes(size);
        using var container = new MemoryStream();
        await FileEnvelope.EncryptAsync(new MemoryStream(source), container, algorithm, key);
        using var result = new MemoryStream();
        await FileEnvelope.DecryptAsync(container, result, key);
        Require(source.SequenceEqual(result.ToArray()) && container.Length == 70L + 16 * (size / 16 + 1),
            $"{algorithm} round trip {size} bytes");
    }
    using var valid = new MemoryStream();
    await FileEnvelope.EncryptAsync(new MemoryStream(new byte[100]), valid, algorithm, key);
    using var other = new MemoryStream();
    await FileEnvelope.EncryptAsync(new MemoryStream(new byte[100]), other, algorithm, key);
    Require(!valid.ToArray().SequenceEqual(other.ToArray()), algorithm + " randomized envelope");
    foreach (var part in new[] { "key", "header", "ciphertext", "tag", "truncated" })
    {
        var bytes = valid.ToArray();
        var readKey = key;
        switch (part)
        {
            case "key": readKey = RandomNumberGenerator.GetBytes(32); break;
            case "header": bytes[22] ^= 1; break;
            case "ciphertext": bytes[40] ^= 1; break;
            case "tag": bytes[^1] ^= 1; break;
            case "truncated": Array.Resize(ref bytes, bytes.Length - 1); break;
        }
        using var recovered = new MemoryStream();
        bool rejected = false;
        try { await FileEnvelope.DecryptAsync(new MemoryStream(bytes), recovered, readKey); }
        catch (Exception e) when (e is CryptographicException or InvalidDataException) { rejected = true; }
        Require(rejected && recovered.Length == 0, $"{algorithm} rejected {part} before plaintext");
    }
}
