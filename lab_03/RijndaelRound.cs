using CryptoLab;

namespace CryptoLab3;

internal sealed class RijndaelRound(RijndaelField field, int blockSize) : IRoundTransformation
{
    public byte[] Transform(ReadOnlySpan<byte> input, ReadOnlySpan<byte> roundKey)
    {
        if (input.Length != blockSize || roundKey.Length != blockSize)
            throw new ArgumentException($"The state and round key must each contain {blockSize} bytes.");
        var state = input.ToArray();
        Forward(state, roundKey, final: false);
        return state;
    }

    internal void Forward(Span<byte> state, ReadOnlySpan<byte> key, bool final)
    {
        SubstituteAndShift(state, inverse: false);
        if (!final) MixColumns(state, inverse: false);
        AddKey(state, key);
    }

    internal void Inverse(Span<byte> state, ReadOnlySpan<byte> key, bool final)
    {
        AddKey(state, key);
        if (!final) MixColumns(state, inverse: true);
        SubstituteAndShift(state, inverse: true);
    }

    internal void AddKey(Span<byte> state, ReadOnlySpan<byte> key)
    {
        for (var i = 0; i < state.Length; i++) state[i] = field.Add(state[i], key[i]);
    }

    private void SubstituteAndShift(Span<byte> state, bool inverse)
    {
        var columns = state.Length / 4;
        ReadOnlySpan<int> shifts = columns == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
        var table = inverse ? field.Inverse : field.Forward;
        Span<byte> original = stackalloc byte[state.Length];
        state.CopyTo(original);
        for (var row = 0; row < 4; row++)
        {
            var shift = inverse ? columns - shifts[row] : shifts[row];
            for (var column = 0; column < columns; column++)
                state[4 * column + row] = table[original[4 * ((column + shift) % columns) + row]];
        }
    }

    private void MixColumns(Span<byte> state, bool inverse)
    {
        for (var i = 0; i < state.Length; i += 4)
        {
            var column = state.Slice(i, 4);
            if (inverse)
            {
                // Multiply by M^2 first. The forward matrix M then gives M^3 = M^-1.
                var even = field.Double(field.Double(field.Add(column[0], column[2])));
                var odd = field.Double(field.Double(field.Add(column[1], column[3])));
                column[0] = field.Add(column[0], even);
                column[2] = field.Add(column[2], even);
                column[1] = field.Add(column[1], odd);
                column[3] = field.Add(column[3], odd);
            }

            var total = field.Add(field.Add(column[0], column[1]), field.Add(column[2], column[3]));
            var first = column[0];
            for (var row = 0; row < 4; row++)
            {
                var next = row == 3 ? first : column[row + 1];
                var doubled = field.Double(field.Add(column[row], next));
                column[row] = field.Add(column[row], field.Add(total, doubled));
            }
        }
    }
}
