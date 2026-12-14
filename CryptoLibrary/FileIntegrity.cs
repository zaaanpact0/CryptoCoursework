using System;
using System.Security.Cryptography;

namespace CryptoLibrary;

public static class FileIntegrity
{
    public const int MasterKeySize = 16;
    public const int EncryptionKeySize = 16;
    public const int MacKeySize = 32;

    // Из исходного ключа получаем отдельные ключи для шифрования и HMAC.
    public static (byte[] EncryptionKey, byte[] MacKey) DeriveKeys(
        ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt)
    {
        if (masterKey.Length != MasterKeySize)
            throw new ArgumentException("Ключ должен содержать 16 байтов.", nameof(masterKey));
        if (salt.Length != EncryptedFileFormat.SaltSize)
            throw new ArgumentException("Соль должна содержать 16 байтов.", nameof(salt));

        Span<byte> material = stackalloc byte[EncryptionKeySize + MacKeySize];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, material,
                salt, "CryptoCoursework/v1"u8);
            return (material[..EncryptionKeySize].ToArray(),
                material[EncryptionKeySize..].ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    // Тег вычисляется от заголовка и шифротекста, без самого тега.
    public static byte[] ComputeTag(ReadOnlySpan<byte> macKey, ReadOnlySpan<byte> data)
    {
        if (macKey.Length != MacKeySize)
            throw new ArgumentException("Ключ HMAC должен содержать 32 байта.", nameof(macKey));
        return HMACSHA256.HashData(macKey, data);
    }

    public static bool VerifyTag(ReadOnlySpan<byte> macKey, ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> tag)
    {
        if (tag.Length != EncryptedFileFormat.TagSize)
            return false;

        byte[] expected = ComputeTag(macKey, data);
        // Сравниваем теги без раннего выхода при несовпадении байтов.
        return CryptographicOperations.FixedTimeEquals(expected, tag);
    }
}
