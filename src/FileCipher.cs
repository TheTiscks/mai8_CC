using Cgcp.Cryptography;

namespace Cgcp;

public enum CipherKind : byte { Loki97 = 1, Rc5 = 2 }


public static class FileCipher
{
    public const int MaxFileSize = 16 * 1024 * 1024;

    public static byte[] Encrypt(byte[] plain, byte[] key, CipherKind kind)
    {
        if (plain.Length > MaxFileSize)
            throw new ArgumentException("Максимальный размер файла — 16 МиБ.");
        using IBlockCipher cipher = CreateCipher(kind, key);
        int blockSize = cipher.BlockSize;
        int padding = blockSize - plain.Length % blockSize;
        int start = 5 + blockSize;
        var result = new byte[start + plain.Length + padding];
        "CGC3"u8.CopyTo(result);
        result[4] = (byte)kind;
        byte[] previous = Security.RandomBytes(blockSize);
        previous.CopyTo(result, 5);
        plain.CopyTo(result, start);
        result.AsSpan(start + plain.Length, padding).Fill((byte)padding);

        for (int offset = start; offset < result.Length; offset += blockSize)
        {
            Span<byte> block = result.AsSpan(offset, blockSize);
            for (int i = 0; i < blockSize; i++)
                block[i] ^= previous[i];
            cipher.EncryptBlock(block, block);
            block.CopyTo(previous);
        }
        return result;
    }

    public static byte[] Decrypt(byte[] encrypted, byte[] key)
    {
        if (encrypted.Length >= 4 && encrypted.AsSpan(0, 4).SequenceEqual("CGC2"u8))
            throw new InvalidDataException("Файл создан старой версией. Расшифруйте его старым клиентом и загрузите заново.");
        if (encrypted.Length < 5 || encrypted.Length > MaxFileSize + 37 ||
            !encrypted.AsSpan(0, 4).SequenceEqual("CGC3"u8))
            throw new InvalidDataException("Неизвестный или повреждённый формат файла.");
        using IBlockCipher cipher = CreateCipher((CipherKind)encrypted[4], key);
        int blockSize = cipher.BlockSize;
        int start = 5 + blockSize;
        int bodyLength = encrypted.Length - start;
        if (bodyLength < blockSize || bodyLength % blockSize != 0)
            throw new InvalidDataException("Зашифрованный файл обрезан.");
        var plain = new byte[bodyLength];
        for (int offset = 0; offset < bodyLength; offset += blockSize)
        {
            Span<byte> block = plain.AsSpan(offset, blockSize);
            cipher.DecryptBlock(encrypted.AsSpan(start + offset, blockSize), block);
            // перед первым блоком IV, перед остальными предыдущий шифроблок.
            for (int i = 0; i < blockSize; i++)
                block[i] ^= encrypted[start + offset - blockSize + i];
        }
        int padding = plain[^1];
        if (padding < 1 || padding > blockSize)
            throw new InvalidDataException("Некорректное дополнение файла.");
        for (int i = plain.Length - padding; i < plain.Length; i++)
            if (plain[i] != padding)
                throw new InvalidDataException("Некорректное дополнение файла.");
        if (plain.Length - padding > MaxFileSize)
            throw new InvalidDataException("Файл превышает лимит 16 МиБ.");
        byte[] result = plain[..^padding];
        Array.Clear(plain);
        return result;
    }

    private static IBlockCipher CreateCipher(CipherKind kind, byte[] key) => kind switch
    {
        CipherKind.Loki97 => new Loki97Cipher(key),
        CipherKind.Rc5 => new Rc5Cipher(key),
        _ => throw new ArgumentException("Неизвестный алгоритм шифрования.")
    };
}
