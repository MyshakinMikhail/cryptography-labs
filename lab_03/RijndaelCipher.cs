using CryptoLab;

namespace CryptoLab3;

public sealed class RijndaelCipher : ISymmetricCipher
{
    private readonly RijndaelRound _round;
    private volatile IReadOnlyList<byte[]>? _keys;

    public RijndaelCipher(int blockSizeBytes = 16, byte modulus = 0x1b)
    {
        if (blockSizeBytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBytes));
        BlockSizeBytes = blockSizeBytes;
        var field = new RijndaelField(modulus);
        KeyExpander = new RijndaelKeyExpander(blockSizeBytes, field);
        _round = new RijndaelRound(field, blockSizeBytes);
    }

    public int BlockSizeBytes { get; }
    public IKeyExpander KeyExpander { get; }
    public IRoundTransformation RoundTransformation => _round;

    public void SetKey(ReadOnlySpan<byte> key) => _keys = KeyExpander.ExpandKey(key);

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var keys = Prepare(input, output);
        var state = output[..BlockSizeBytes];
        _round.AddKey(state, keys[0]);
        for (var i = 1; i < keys.Count; i++)
            _round.Forward(state, keys[i], final: i == keys.Count - 1);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var keys = Prepare(input, output);
        var state = output[..BlockSizeBytes];
        for (var i = keys.Count - 1; i > 0; i--)
            _round.Inverse(state, keys[i], final: i == keys.Count - 1);
        _round.AddKey(state, keys[0]);
    }

    private IReadOnlyList<byte[]> Prepare(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSizeBytes || output.Length < BlockSizeBytes)
            throw new ArgumentException($"Expected one {BlockSizeBytes}-byte block and sufficient output space.");
        var keys = _keys ?? throw new InvalidOperationException("Call SetKey before processing a block.");
        input.CopyTo(output);
        return keys;
    }
}
