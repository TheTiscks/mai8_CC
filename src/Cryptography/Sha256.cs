using System.Buffers.Binary;

namespace Cgcp.Cryptography;

public sealed class Sha256 : IDisposable
{
    private readonly uint[] state = new uint[8];
    private readonly uint[] schedule = new uint[64];
    private readonly byte[] buffer = new byte[64];
    private ulong length;
    private int buffered;
    private bool finished;

    public Sha256() => Reset();

    public void Reset()
    {
        ReadOnlySpan<uint> initial = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
        initial.CopyTo(state);
        length = 0;
        buffered = 0;
        finished = false;
        Array.Clear(buffer);
    }

    public void Append(ReadOnlySpan<byte> data)
    {
        if (finished)
            throw new InvalidOperationException("Хеш уже завершён. Сначала вызовите Reset().");
        if ((ulong)data.Length > ulong.MaxValue / 8 - length)
            throw new ArgumentException("Сообщение слишком велико для SHA-256.");
        length += (ulong)data.Length;
        while (!data.IsEmpty)
        {
            int count = Math.Min(64 - buffered, data.Length);
            data[..count].CopyTo(buffer.AsSpan(buffered));
            buffered += count;
            data = data[count..];
            if (buffered == 64)
            {
                Compress(buffer);
                buffered = 0;
            }
        }
    }

    public void Finish(Span<byte> result)
    {
        if (result.Length != 32)
            throw new ArgumentException("SHA-256 возвращает 32 байта.");
        if (finished)
            throw new InvalidOperationException("Хеш уже завершён.");
        buffer[buffered++] = 0x80;
        if (buffered > 56)
        {
            buffer.AsSpan(buffered).Clear();
            Compress(buffer);
            buffered = 0;
        }
        buffer.AsSpan(buffered, 56 - buffered).Clear();
        BinaryPrimitives.WriteUInt64BigEndian(buffer.AsSpan(56), length * 8);
        Compress(buffer);
        for (int index = 0; index < state.Length; index++)
            BinaryPrimitives.WriteUInt32BigEndian(result[(4 * index)..], state[index]);
        finished = true;
    }

    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        using var hash = new Sha256();
        var result = new byte[32];
        hash.Append(data);
        hash.Finish(result);
        return result;
    }

    private void Compress(ReadOnlySpan<byte> block)
    {
        ReadOnlySpan<uint> constants =
        [
            0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
            0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
            0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
            0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
            0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
            0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
            0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
            0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
        ];
        unchecked
        {
            for (int index = 0; index < 16; index++)
                schedule[index] = BinaryPrimitives.ReadUInt32BigEndian(block[(index * 4)..]);
            for (int index = 16; index < 64; index++)
            {
                uint x = schedule[index - 15], y = schedule[index - 2];
                uint small0 = RotateRight(x, 7) ^ RotateRight(x, 18) ^ (x >> 3);
                uint small1 = RotateRight(y, 17) ^ RotateRight(y, 19) ^ (y >> 10);
                schedule[index] = schedule[index - 16] + small0 + schedule[index - 7] + small1;
            }
            uint a = state[0], b = state[1], c = state[2], d = state[3];
            uint e = state[4], f = state[5], g = state[6], h = state[7];
            for (int index = 0; index < 64; index++)
            {
                uint large1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
                uint choice = (e & f) ^ (~e & g);
                uint temp1 = h + large1 + choice + constants[index] + schedule[index];
                uint large0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
                uint majority = (a & b) ^ (a & c) ^ (b & c);
                uint temp2 = large0 + majority;
                (h, g, f, e, d, c, b, a) = (g, f, e, d + temp1, c, b, a, temp1 + temp2);
            }
            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }
    }

    private static uint RotateRight(uint value, int count) => (value >> count) | (value << (32 - count));

    public void Dispose()
    {
        Array.Clear(state);
        Array.Clear(schedule);
        Array.Clear(buffer);
        finished = true;
    }
}
