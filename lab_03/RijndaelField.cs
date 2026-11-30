namespace CryptoLab3;

internal sealed class RijndaelField
{
    private readonly GaloisFieldService _service = new();
    private readonly byte _modulus;
    private readonly Lazy<byte[]> _forward;
    private readonly Lazy<byte[]> _inverse;
    private readonly byte[] _doubles = new byte[256];

    internal RijndaelField(byte modulus)
    {
        _service.ValidateModulus(modulus);
        _modulus = modulus;
        _forward = new Lazy<byte[]>(() => BuildTable(inverse: false));
        _inverse = new Lazy<byte[]>(() => BuildTable(inverse: true));
        for (var i = 0; i < _doubles.Length; i++)
            _doubles[i] = _service.Multiply((byte)i, 2, modulus);
    }

    internal byte[] Forward => _forward.Value;
    internal byte[] Inverse => _inverse.Value;
    internal byte Double(byte value) => _doubles[value];
    internal byte Add(byte a, byte b) => _service.Add(a, b);

    private byte[] BuildTable(bool inverse)
    {
        var table = new byte[256];
        for (var i = 0; i < table.Length; i++)
        {
            var x = (byte)i;
            if (inverse)
            {
                x = (byte)(Rotate(x, 1) ^ Rotate(x, 3) ^ Rotate(x, 6) ^ 0x05);
                table[i] = ReciprocalOrZero(x);
            }
            else
            {
                x = ReciprocalOrZero(x);
                table[i] = (byte)(x ^ Rotate(x, 1) ^ Rotate(x, 2) ^ Rotate(x, 3) ^ Rotate(x, 4) ^ 0x63);
            }
        }
        return table;
    }

    private byte ReciprocalOrZero(byte x) => x == 0 ? (byte)0 : _service.Inverse(x, _modulus);

    private static byte Rotate(byte x, int count) => (byte)((x << count) | (x >> (8 - count)));
}
