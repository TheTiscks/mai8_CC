namespace Cgcp.Cryptography;

public interface IBlockCipher : IDisposable
{
    int BlockSize { get; }
    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
