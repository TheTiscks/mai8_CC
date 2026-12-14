using System.Buffers.Binary;

namespace Cgcp.Cryptography;

public sealed class Rc5Cipher : IBlockCipher
{
    private readonly uint[] subkeys = new uint[26];
    private bool disposed;
    public int BlockSize => 8;

    public Rc5Cipher(ReadOnlySpan<byte> key)
    {
        if (key.Length != 16)
            throw new ArgumentException("Ключ RC5 должен содержать 16 байт (32 HEX-символа).");
        var words = new uint[4];
        for (int i = 0; i < words.Length; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);
        unchecked
        {
            subkeys[0] = 0xB7E15163;
            for (int i = 1; i < subkeys.Length; i++)
                subkeys[i] = subkeys[i - 1] + 0x9E3779B9;
            uint a = 0, b = 0;
            int s = 0, l = 0;
            for (int step = 0; step < 3 * subkeys.Length; step++)
            {
                a = subkeys[s] = RotateLeft(subkeys[s] + a + b, 3);
                b = words[l] = RotateLeft(words[l] + a + b, a + b);
                s = (s + 1) % subkeys.Length;
                l = (l + 1) % words.Length;
            }
        }
        Array.Clear(words);
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(input) + subkeys[0];
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]) + subkeys[1];
            for (int round = 1; round <= 12; round++)
            {
                a = RotateLeft(a ^ b, b) + subkeys[2 * round];
                b = RotateLeft(b ^ a, a) + subkeys[2 * round + 1];
            }
            BinaryPrimitives.WriteUInt32LittleEndian(output, a);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(input);
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]);
            for (int round = 12; round >= 1; round--)
            {
                b = RotateRight(b - subkeys[2 * round + 1], a) ^ a;
                a = RotateRight(a - subkeys[2 * round], b) ^ b;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(output, a - subkeys[0]);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b - subkeys[1]);
        }
    }

    // В C# число сдвига uint берётся по модулю 32 - в т.ч. нулевой сдвиг
    private static uint RotateLeft(uint value, uint count) => (value << (int)count) | (value >> (32 - (int)(count & 31)));
    private static uint RotateRight(uint value, uint count) => (value >> (int)count) | (value << (32 - (int)(count & 31)));
    private void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (input.Length != BlockSize || output.Length != BlockSize)
            throw new ArgumentException("RC5 ожидает блок длиной 8 байт.");
    }
    public void Dispose()
    {
        Array.Clear(subkeys);
        disposed = true;
    }
}
