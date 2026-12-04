namespace CryptoLibrary;

public interface IBlockCipher
{
    int BlockSize { get; }
    int KeySize { get; }

    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
