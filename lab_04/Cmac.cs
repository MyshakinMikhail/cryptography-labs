using CryptoLab3;

namespace CryptoLab4;

internal static class Cmac
{
    // Multiplication by x in GF(2^128), with the most significant bit first.
    private static byte[] Double(byte[] block)
    {
        var result = new byte[16];
        int carry = 0;
        for (int i = 15; i >= 0; i--)
        {
            result[i] = (byte)((block[i] << 1) | carry);
            carry = block[i] >> 7;
        }
        if (carry != 0) result[15] ^= 0x87;
        return result;
    }

    public static byte[] Compute(byte[] key, ReadOnlySpan<byte> message)
    {
        var cipher = new RijndaelCipher();
        cipher.SetKey(key);
        var state = new byte[16];
        var zeroEncrypted = new byte[16];
        cipher.EncryptBlock(state, zeroEncrypted);
        var subkey = Double(zeroEncrypted);
        while (message.Length > 16)
        {
            for (int i = 0; i < 16; i++) state[i] ^= message[i];
            cipher.EncryptBlock(state, state);
            message = message[16..];
        }
        for (int i = 0; i < message.Length; i++) state[i] ^= message[i];
        if (message.Length < 16)
        {
            state[message.Length] ^= 0x80;
            subkey = Double(subkey);
        }
        for (int i = 0; i < 16; i++) state[i] ^= subkey[i];
        cipher.EncryptBlock(state, state);
        return state;
    }
}
