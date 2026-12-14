using System.Buffers.Binary;

namespace Cgcp.Cryptography;

public sealed class Loki97Cipher : IBlockCipher
{
    private readonly byte[] s1;
    private readonly byte[] s2;
    private readonly ulong[,] permutation;
    private readonly ulong[] subkeys;
    private bool disposed;

    public int BlockSize => 16;

    public Loki97Cipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ LOKI97 должен содержать 16, 24 или 32 байта.");
        s1 = CreateSubstitution(13, 0x2911);
        s2 = CreateSubstitution(11, 0x0AA7);
        permutation = CreatePermutation();
        subkeys = ExpandKey(key);
    }

    private static byte[] CreateSubstitution(int bits, int polynomial)
    {
        var result = new byte[1 << bits];
        for (int input = 0; input < result.Length; input++)
        {
            int inverted = input ^ (result.Length - 1);
            int square = Multiply(inverted, inverted, bits, polynomial);
            result[input] = (byte)Multiply(square, inverted, bits, polynomial);
        }
        return result;
    }

    private static int Multiply(int a, int b, int bits, int polynomial)
    {
        int result = 0;
        while (b != 0)
        {
            if ((b & 1) != 0)
                result ^= a;
            b >>= 1;
            a <<= 1;
            if ((a & (1 << bits)) != 0)
                a ^= polynomial;
        }
        return result;
    }

    private static ulong[,] CreatePermutation()
    {
        // входной бит 63 -> 56, 62 -> 48, ..., 0 -> 7.
        var table = new ulong[8, 256];
        for (int byteIndex = 0; byteIndex < 8; byteIndex++)
        for (int value = 0; value < 256; value++)
        for (int bit = 0; bit < 8; bit++)
        {
            if ((value & (1 << bit)) != 0)
                table[byteIndex, value] |= 1UL << (8 * bit + 7 - byteIndex);
        }
        return table;
    }

    private ulong Function(ulong a, ulong b)
    {
        // KP - младшие 32 бита B управляют обменом пар битов половин A.
        uint left = (uint)(a >> 32);
        uint right = (uint)a;
        uint exchange = (left ^ right) & (uint)b;
        ulong permuted = ((ulong)(left ^ exchange) << 32) | (right ^ exchange);
        // E и Sa от младшего выходного байта к старшему.
        ulong substituted =
            (ulong)s1[(int)(permuted & 0x1FFF)] |
            ((ulong)s2[(int)((permuted >> 8) & 0x7FF)] << 8) |
            ((ulong)s1[(int)((permuted >> 16) & 0x1FFF)] << 16) |
            ((ulong)s2[(int)((permuted >> 24) & 0x7FF)] << 24) |
            ((ulong)s2[(int)((permuted >> 32) & 0x7FF)] << 32) |
            ((ulong)s1[(int)((permuted >> 40) & 0x1FFF)] << 40) |
            ((ulong)s2[(int)((permuted >> 48) & 0x7FF)] << 48) |
            ((ulong)s1[(int)(((permuted >> 56) | (permuted << 8)) & 0x1FFF)] << 56);
        ulong diffused = 0;
        for (int index = 0; index < 8; index++)
            diffused |= permutation[index, (byte)(substituted >> (8 * index))];
        // Sb использует старшие 32 бита B
        return
            (ulong)s1[(int)((diffused & 0xFF) | (((b >> 32) & 0x1F) << 8))] |
            ((ulong)s1[(int)(((diffused >> 8) & 0xFF) | (((b >> 37) & 0x1F) << 8))] << 8) |
            ((ulong)s2[(int)(((diffused >> 16) & 0xFF) | (((b >> 42) & 7) << 8))] << 16) |
            ((ulong)s2[(int)(((diffused >> 24) & 0xFF) | (((b >> 45) & 7) << 8))] << 24) |
            ((ulong)s1[(int)(((diffused >> 32) & 0xFF) | (((b >> 48) & 0x1F) << 8))] << 32) |
            ((ulong)s1[(int)(((diffused >> 40) & 0xFF) | (((b >> 53) & 0x1F) << 8))] << 40) |
            ((ulong)s2[(int)(((diffused >> 48) & 0xFF) | (((b >> 58) & 7) << 8))] << 48) |
            ((ulong)s2[(int)(((diffused >> 56) & 0xFF) | (((b >> 61) & 7) << 8))] << 56);
    }

    private ulong[] ExpandKey(ReadOnlySpan<byte> key)
    {
        ulong k4 = BinaryPrimitives.ReadUInt64BigEndian(key);
        ulong k3 = BinaryPrimitives.ReadUInt64BigEndian(key[8..]);
        ulong k2 = key.Length >= 24 ? BinaryPrimitives.ReadUInt64BigEndian(key[16..]) : Function(k3, k4);
        ulong k1 = key.Length == 32 ? BinaryPrimitives.ReadUInt64BigEndian(key[24..]) : Function(k4, k3);
        var expanded = new ulong[48];
        unchecked
        {
            for (int index = 0; index < expanded.Length; index++)
            {
                ulong next = k4 ^ Function(k1 + k3 + 0x9E3779B97F4A7C15UL * (ulong)(index + 1), k2);
                (k4, k3, k2, k1) = (k3, k2, k1, next);
                expanded[index] = next;
            }
        }
        return expanded;
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(input);
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(input[8..]);
        unchecked
        {
            for (int round = 0; round < 16; round++)
            {
                ulong mixed = right + subkeys[3 * round];
                (left, right) = (mixed + subkeys[3 * round + 2], left ^ Function(mixed, subkeys[3 * round + 1]));
            }
        }
        BinaryPrimitives.WriteUInt64BigEndian(output, right);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], left);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(input);
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(input[8..]);
        unchecked
        {
            for (int round = 15; round >= 0; round--)
            {
                ulong mixed = left - subkeys[3 * round + 2];
                (left, right) = (right ^ Function(mixed, subkeys[3 * round + 1]), mixed - subkeys[3 * round]);
            }
        }
        BinaryPrimitives.WriteUInt64BigEndian(output, left);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], right);
    }

    private void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (input.Length != BlockSize || output.Length != BlockSize)
            throw new ArgumentException("LOKI97 ожидает блок длиной 16 байт.");
    }

    public void Dispose()
    {
        Array.Clear(subkeys);
        disposed = true;
    }
}
