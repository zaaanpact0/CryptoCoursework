using System;

namespace CryptoLibrary;

public sealed class CbcMode
{
    private readonly IBlockCipher cipher;
    private readonly int blockSize;

    public CbcMode(IBlockCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        this.cipher = cipher;
        blockSize = cipher.BlockSize;
        if (blockSize < 1 || blockSize > 255)
            throw new ArgumentException("Некорректный размер блока.", nameof(cipher));
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        ValidateIv(iv);
        byte[] padded = Pkcs7Padding.Pad(plaintext, blockSize);
        byte[] ciphertext = new byte[padded.Length];
        byte[] previous = iv.ToArray();
        byte[] mixed = new byte[blockSize];

        for (int offset = 0; offset < padded.Length; offset += blockSize)
        {
            // Смешиваем текущий блок с предыдущим шифроблоком (или IV).
            for (int i = 0; i < blockSize; i++)
                mixed[i] = (byte)(padded[offset + i] ^ previous[i]);

            Span<byte> current = ciphertext.AsSpan(offset, blockSize);
            cipher.EncryptBlock(mixed, current);
            current.CopyTo(previous);
        }

        return ciphertext;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        ValidateIv(iv);
        if (ciphertext.IsEmpty || ciphertext.Length % blockSize != 0)
            throw new ArgumentException("Длина шифротекста должна быть кратна размеру блока и больше нуля.", nameof(ciphertext));

        byte[] plaintext = new byte[ciphertext.Length];
        byte[] previous = iv.ToArray();
        byte[] decrypted = new byte[blockSize];

        for (int offset = 0; offset < ciphertext.Length; offset += blockSize)
        {
            ReadOnlySpan<byte> current = ciphertext.Slice(offset, blockSize);
            cipher.DecryptBlock(current, decrypted);

            // После расшифрования отменяем XOR с предыдущим шифроблоком.
            for (int i = 0; i < blockSize; i++)
                plaintext[offset + i] = (byte)(decrypted[i] ^ previous[i]);

            current.CopyTo(previous);
        }

        return Pkcs7Padding.Unpad(plaintext, blockSize);
    }

    private void ValidateIv(ReadOnlySpan<byte> iv)
    {
        if (iv.Length != blockSize)
            throw new ArgumentException("Длина IV должна совпадать с размером блока.", nameof(iv));
    }
}
