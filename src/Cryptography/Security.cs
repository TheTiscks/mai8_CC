using System.Runtime.InteropServices;
using System.Text;

namespace Cgcp.Cryptography;


public static class Security
{
    [DllImport("advapi32.dll", EntryPoint = "SystemFunction036", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool RtlGenRandom([Out] byte[] buffer, uint length);

    public static byte[] RandomBytes(int length)
    {
        var result = new byte[length];
        if (OperatingSystem.IsWindows())
        {
            if (!RtlGenRandom(result, (uint)length))
                throw new IOException("Не удалось получить случайные байты от ОС.");
        }
        else
        {
            using var source = File.OpenRead("/dev/urandom");
            source.ReadExactly(result);
        }
        return result;
    }

    public static string NewId() => Convert.ToHexString(RandomBytes(16)).ToLowerInvariant();

    // SHA256(соль || UTF8(пароль)). Соль каждого пользователя — 16 случайных байт.
    public static byte[] PasswordHash(string password, byte[] salt)
    {
        if (salt.Length != 16)
            throw new ArgumentException("Соль должна содержать 16 байт.");
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            using var hash = new Sha256();
            hash.Append(salt);
            hash.Append(passwordBytes);
            var result = new byte[32];
            hash.Finish(result);
            return result;
        }
        finally { Array.Clear(passwordBytes); }
    }

    public static bool Equal(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        if (first.Length != second.Length)
            return false;
        int difference = 0;
        for (int i = 0; i < first.Length; i++)
            difference |= first[i] ^ second[i];
        return difference == 0;
    }
}
