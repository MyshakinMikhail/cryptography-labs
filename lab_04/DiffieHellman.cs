using System.Numerics;
using System.Runtime.InteropServices;
using CryptoLab;
using CryptoLab2;
using CryptoLab3;

namespace CryptoLab4;

internal static class DiffieHellman
{
    // MODP group 14, RFC 3526 section 3. Generator 2 has prime order (p - 1) / 2.
    internal static readonly BigInteger P = new(Convert.FromHexString(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"), isUnsigned: true, isBigEndian: true);
    private static readonly BigInteger Q = (P - 1) / 2;

    // Lab 2 supplies /dev/urandom and unbiased sampling. On Windows request OS entropy.
    private sealed class WindowsEntropy : IRandomBytes
    {
        [DllImport("bcrypt.dll", ExactSpelling = true)]
        private static extern int BCryptGenRandom(IntPtr algorithm, [Out] byte[] buffer, int length, uint flags);

        public void Fill(Span<byte> bytes)
        {
            var buffer = new byte[bytes.Length];
            if (BCryptGenRandom(IntPtr.Zero, buffer, buffer.Length, 2) != 0)
                throw new IOException("Система не предоставила случайные байты.");
            buffer.AsSpan().CopyTo(bytes);
            Array.Clear(buffer);
        }
    }

    public static BigInteger NewExponent() =>
        new RandomIntegers(OperatingSystem.IsWindows() ? new WindowsEntropy() : null).Below(Q - 2) + 2;

    public static BigInteger PublicValue(BigInteger exponent) => NumberTheory.ModPow(2, exponent, P);

    public static BigInteger Shared(BigInteger other, BigInteger exponent)
    {
        if (other < 2 || other > P - 2 || NumberTheory.ModPow(other, Q, P) != 1)
            throw new InvalidDataException("Открытое значение вне подгруппы Диффи–Хеллмана.");
        return NumberTheory.ModPow(other, exponent, P);
    }

    public static (byte[] Des, byte[] Rijndael) Keys(BigInteger secret)
    {
        var z = secret.ToByteArray(isUnsigned: true, isBigEndian: true);
        var encoded = new byte[256];
        z.CopyTo(encoded, encoded.Length - z.Length);

        // AES-CMAC-PRF-128 with a 256-byte variable-length key and distinct labels.
        var master = Cmac.Compute(new byte[16], encoded);
        var des = Cmac.Compute(master, "lab04/DES"u8)[..8];
        for (int i = 0; i < des.Length; i++)
        {
            des[i] &= 0xfe;
            if (BitOperations.PopCount(des[i]) % 2 == 0) des[i] |= 1;
        }
        return (des, Cmac.Compute(master, "lab04/Rijndael-128"u8));
    }

    public static (string Des, string Rijndael) CheckBlocks(BigInteger secret)
    {
        var keys = Keys(secret);
        var desBlock = new byte[8];
        new DesCipher(keys.Des).EncryptBlock("LAB4-DES"u8, desBlock);
        var rijndaelBlock = new byte[16];
        var rijndael = new RijndaelCipher();
        rijndael.SetKey(keys.Rijndael);
        rijndael.EncryptBlock("LAB4-RIJNDAEL128"u8, rijndaelBlock);
        return (Convert.ToHexString(desBlock), Convert.ToHexString(rijndaelBlock));
    }
}
