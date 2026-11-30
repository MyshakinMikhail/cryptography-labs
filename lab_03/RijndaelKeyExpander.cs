using CryptoLab;

namespace CryptoLab3;

internal sealed class RijndaelKeyExpander(int blockSize, RijndaelField field) : IKeyExpander
{
    public IReadOnlyList<byte[]> ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Rijndael requires a 16-, 24- or 32-byte key.", nameof(key));

        var rounds = Math.Max(blockSize, key.Length) / 4 + 6;
        var expanded = new byte[(rounds + 1) * blockSize];
        key.CopyTo(expanded);
        var sBox = field.Forward;
        byte roundConstant = 1;
        Span<byte> word = stackalloc byte[4];
        for (var offset = key.Length; offset < expanded.Length; offset += 4)
        {
            expanded.AsSpan(offset - 4, 4).CopyTo(word);
            if (offset % key.Length == 0)
            {
                var first = word[0];
                word[0] = field.Add(sBox[word[1]], roundConstant);
                word[1] = sBox[word[2]];
                word[2] = sBox[word[3]];
                word[3] = sBox[first];
                roundConstant = field.Double(roundConstant);
            }
            else if (key.Length == 32 && offset % key.Length == 16)
            {
                for (var i = 0; i < 4; i++) word[i] = sBox[word[i]];
            }
            for (var i = 0; i < 4; i++)
                expanded[offset + i] = field.Add(expanded[offset - key.Length + i], word[i]);
        }

        var keys = new byte[rounds + 1][];
        for (var i = 0; i < keys.Length; i++) keys[i] = expanded.AsSpan(i * blockSize, blockSize).ToArray();
        return keys;
    }
}
