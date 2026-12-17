using CryptoLab;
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

static void KnownAnswer(ISymmetricCipher cipher, string plain, string encrypted, string name)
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

static bool RejectsArgument(Action operation)
{
    try { operation(); }
    catch (ArgumentException) { return true; }
    return false;
}

foreach (var cipher in new ISymmetricCipher[] { new RC6(new byte[32]), new Serpent(new byte[32]) })
{
    foreach (int length in new[] { 17, 32, 15, 0 })
    {
        var input = new byte[length];
        var output = new byte[16];
        Require(RejectsArgument(() => cipher.EncryptBlock(input, output)) &&
                RejectsArgument(() => cipher.DecryptBlock(input, output)),
            $"{cipher.GetType().Name} rejects {length}-byte block");
    }
    Require(RejectsArgument(() => cipher.EncryptBlock(new byte[16], new byte[15])) &&
            RejectsArgument(() => cipher.DecryptBlock(new byte[16], new byte[15])),
        $"{cipher.GetType().Name} rejects short output");
}

foreach (ISymmetricCipher cipher in new ISymmetricCipher[] { new RC6(), new Serpent() })
{
    var block = new byte[16];
    bool uninitialized = false;
    try { cipher.EncryptBlock(block, block); }
    catch (InvalidOperationException) { uninitialized = true; }
    Require(uninitialized && RejectsArgument(() => cipher.SetKey(new byte[31])),
        $"{cipher.GetType().Name} requires a 32-byte key");
    cipher.SetKey(new byte[32]);
    cipher.EncryptBlock(block, block);
    var first = block.ToArray();
    cipher.SetKey(Enumerable.Repeat((byte)1, 32).ToArray());
    cipher.EncryptBlock(new byte[16], block);
    Require(!block.SequenceEqual(first), $"{cipher.GetType().Name} rekey");
    cipher.SetKey(new byte[32]);
    cipher.DecryptBlock(first, first);
    Require(first.SequenceEqual(new byte[16]), $"{cipher.GetType().Name} in-place decryption");
}

for (int box = 0; box < 8; box++)
{
    // Bit positions 0..15 and 16..31 each enumerate all four-bit inputs.
    uint[] state = [0xAAAAAAAA, 0xCCCCCCCC, 0xF0F0F0F0, 0xFF00FF00];
    var original = state.ToArray();
    Serpent.ApplyBox(state, box, inverse: false);
    Serpent.ApplyBox(state, box, inverse: true);
    Require(state.SequenceEqual(original), $"Serpent S{box} inverse on all 16 inputs");
}
static bool LinearIsInvertible()
{
    for (int bit = 0; bit < 128; bit++)
    {
        uint[] basis = new uint[4];
        basis[bit / 32] = 1u << (bit % 32);
        var state = basis.ToArray();
        Serpent.Linear(state);
        Serpent.UndoLinear(state);
        if (!state.SequenceEqual(basis)) return false;
    }
    return true;
}
Require(LinearIsInvertible(), "Serpent inverse linear transform on 128 basis vectors");

// Version 1 fixtures produced by the original implementation with key 00..1F and plaintext 00..10.
foreach (var (name, fixture) in new[]
{
    ("RC6", ApiChecks.LegacyRc6),
    ("Serpent", "TUFJNAECfWhqpnlhCsmP+ODDwYNHWWd8fhMvRG37vJxzmKd69TM8djmaAmdMnK4PLny5p2yk7oafS5abRKfdbDr+HEHhXnptkuipti3/WA2P02IeOFSb0Tn1F5eNMRtmvPewq9Jl")
})
{
    using var previous = new MemoryStream(Convert.FromBase64String(fixture));
    using var restored = new MemoryStream();
    byte[] key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    await FileEnvelope.DecryptAsync(previous, restored, key);
    Require(restored.ToArray().SequenceEqual(key.Take(17)), name + " version 1 compatibility");
}

foreach (var algorithm in Enum.GetValues<Algorithm>())
foreach (var mode in Enum.GetValues<FileCipherMode>())
{
    byte[] key = RandomNumberGenerator.GetBytes(32);
    foreach (int size in new[] { 0, 1, 15, 16, 17, 65520, 65535, 65536, 65537, 131073 })
    {
        var source = RandomNumberGenerator.GetBytes(size);
        using var container = new MemoryStream();
        await FileEnvelope.EncryptAsync(new MemoryStream(source), container, algorithm, mode, key);
        using var result = new MemoryStream();
        await FileEnvelope.DecryptAsync(container, result, key);
        Require(source.SequenceEqual(result.ToArray()) && container.Length == 71L + 16 * (size / 16 + 1),
            $"{algorithm} {mode} round trip {size} bytes");
    }
    using var valid = new MemoryStream();
    await FileEnvelope.EncryptAsync(new MemoryStream(new byte[100]), valid, algorithm, mode, key);
    using var other = new MemoryStream();
    await FileEnvelope.EncryptAsync(new MemoryStream(new byte[100]), other, algorithm, mode, key);
    Require(!valid.ToArray().SequenceEqual(other.ToArray()), algorithm + " randomized envelope");
    foreach (var part in new[] { "key", "header", "mode", "ciphertext", "tag", "truncated" })
    {
        var bytes = valid.ToArray();
        var readKey = key;
        switch (part)
        {
            case "key": readKey = RandomNumberGenerator.GetBytes(32); break;
            case "header": bytes[22] ^= 1; break;
            case "mode": bytes[38] = (byte)(mode == FileCipherMode.Cbc ? FileCipherMode.Ctr : FileCipherMode.Cbc); break;
            case "ciphertext": bytes[40] ^= 1; break;
            case "tag": bytes[^1] ^= 1; break;
            case "truncated": Array.Resize(ref bytes, bytes.Length - 1); break;
        }
        using var recovered = new MemoryStream();
        bool rejected = false;
        try { await FileEnvelope.DecryptAsync(new MemoryStream(bytes), recovered, readKey); }
        catch (Exception e) when (e is CryptographicException or InvalidDataException) { rejected = true; }
        Require(rejected && recovered.Length == 0, $"{algorithm} {mode} rejected {part} before plaintext");
    }
}
