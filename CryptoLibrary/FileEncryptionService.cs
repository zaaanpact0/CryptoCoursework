using System;
using System.IO;
using System.Security.Cryptography;

namespace CryptoLibrary;

// Единая точка входа для шифрования и расшифрования содержимого файлов.
// Чтение и запись файлов на диске выполняет клиентское приложение.
public static class FileEncryptionService
{
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext,
        byte algorithmId, ReadOnlySpan<byte> masterKey)
    {
        ValidateKey(masterKey);
        if (plaintext.Length > EncryptedFileFormat.MaxPlaintextSize)
            throw new ArgumentException("Размер исходного файла превышает 16 МиБ.", nameof(plaintext));
        if (algorithmId != CipherFactory.Rc5Id && algorithmId != CipherFactory.MacGuffinId)
            throw new ArgumentOutOfRangeException(nameof(algorithmId), "Неизвестный алгоритм шифрования.");

        // Для каждого файла генерируются новые соль и IV.
        byte[] salt = RandomNumberGenerator.GetBytes(EncryptedFileFormat.SaltSize);
        byte[] iv = RandomNumberGenerator.GetBytes(EncryptedFileFormat.IvSize);
        var (encryptionKey, macKey) = FileIntegrity.DeriveKeys(masterKey, salt);
        try
        {
            IBlockCipher cipher = CipherFactory.Create(algorithmId, encryptionKey);
            byte[] ciphertext = new CbcMode(cipher).Encrypt(plaintext, iv);
            byte[] data = EncryptedFileFormat.CreateAuthenticatedData(algorithmId, salt, iv, ciphertext);
            byte[] tag = FileIntegrity.ComputeTag(macKey, data);
            return EncryptedFileFormat.AppendTag(data, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> container, ReadOnlySpan<byte> masterKey)
    {
        ValidateKey(masterKey);
        // Сначала проверяем структуру, затем подлинность контейнера.
        EncryptedFileParts parts = EncryptedFileFormat.Parse(container);
        var (encryptionKey, macKey) = FileIntegrity.DeriveKeys(masterKey, parts.Salt);
        try
        {
            ReadOnlySpan<byte> data = container[..^EncryptedFileFormat.TagSize];
            if (!FileIntegrity.VerifyTag(macKey, data, parts.Tag))
                throw new CryptographicException("Неверный ключ или повреждённый контейнер.");

            // CBC вызывается только после успешной проверки HMAC.
            IBlockCipher cipher = CipherFactory.Create(parts.AlgorithmId, encryptionKey);
            byte[] plaintext = new CbcMode(cipher).Decrypt(parts.Ciphertext, parts.Iv);
            if (plaintext.Length > EncryptedFileFormat.MaxPlaintextSize)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new InvalidDataException("Размер восстановленного файла превышает 16 МиБ.");
            }
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> masterKey)
    {
        if (masterKey.Length != FileIntegrity.MasterKeySize)
            throw new ArgumentException("Ключ должен содержать 16 байтов.", nameof(masterKey));
    }
}
