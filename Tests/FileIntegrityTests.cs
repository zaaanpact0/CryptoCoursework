using System;
using System.Security.Cryptography;
using CryptoLibrary;

public static class FileIntegrityTests
{
    public static void Run()
    {
        byte[] masterKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] salt = Convert.FromHexString("101112131415161718191A1B1C1D1E1F");
        byte[] iv = Convert.FromHexString("2021222324252627");
        byte[] ciphertext = Convert.FromHexString("28292A2B2C2D2E2F3031323334353637");

        var (encryptionKey, macKey) = FileIntegrity.DeriveKeys(masterKey, salt);
        // Контрольные значения рассчитаны отдельно по HKDF-SHA-256 и HMAC-SHA-256.
        Check(encryptionKey.AsSpan().SequenceEqual(Convert.FromHexString(
            "1640362D3958C20830E4FC7424A90A17")), "HKDF: ключ шифрования");
        Check(macKey.AsSpan().SequenceEqual(Convert.FromHexString(
            "999B6F7BF74F95BB08B0038192E1F4FCFCBE7C783F904A2970B0F1E0BC6BF843")), "HKDF: ключ HMAC");

        byte[] data = EncryptedFileFormat.CreateAuthenticatedData(CipherFactory.Rc5Id,
            salt, iv, ciphertext);
        byte[] tag = FileIntegrity.ComputeTag(macKey, data);
        Check(tag.AsSpan().SequenceEqual(Convert.FromHexString(
            "C82E3D475F23D04E6D03543E62437680A7AD93070660CE2A68475B721EFE3806")), "HMAC: контрольный пример");
        Check(FileIntegrity.VerifyTag(macKey, data, tag), "Проверка правильного тега");

        // Любое изменение заголовка или шифротекста должно обнаруживаться.
        for (int i = 0; i < data.Length; i++)
        {
            byte[] changed = (byte[])data.Clone();
            changed[i] ^= 1;
            Check(!FileIntegrity.VerifyTag(macKey, changed, tag), $"Изменение байта {i}");
        }
        byte[] changedTag = (byte[])tag.Clone();
        changedTag[0] ^= 1;
        Check(!FileIntegrity.VerifyTag(macKey, data, changedTag), "Изменение тега");
        Check(!FileIntegrity.VerifyTag(macKey, data, tag.AsSpan(0, 31)), "Неполный тег");

        byte[] otherKey = (byte[])masterKey.Clone();
        otherKey[0] ^= 1;
        var wrong = FileIntegrity.DeriveKeys(otherKey, salt);
        Check(!FileIntegrity.VerifyTag(wrong.MacKey, data, tag), "Неправильный ключ");
        byte[] otherSalt = (byte[])salt.Clone();
        otherSalt[0] ^= 1;
        var different = FileIntegrity.DeriveKeys(masterKey, otherSalt);
        Check(!different.EncryptionKey.AsSpan().SequenceEqual(encryptionKey), "Изменение соли: ключ шифрования");
        Check(!different.MacKey.AsSpan().SequenceEqual(macKey), "Изменение соли: ключ HMAC");

        // Проверяем совместимость с форматом контейнера.
        byte[] container = EncryptedFileFormat.AppendTag(data, tag);
        EncryptedFileParts parsed = EncryptedFileFormat.Parse(container);
        Check(FileIntegrity.VerifyTag(macKey, container.AsSpan(0, container.Length - EncryptedFileFormat.TagSize),
            parsed.Tag), "Проверка тега разобранного контейнера");

        ExpectArgumentException(() => FileIntegrity.DeriveKeys(new byte[15], salt));
        ExpectArgumentException(() => FileIntegrity.DeriveKeys(new byte[17], salt));
        ExpectArgumentException(() => FileIntegrity.DeriveKeys(masterKey, new byte[15]));
        ExpectArgumentException(() => FileIntegrity.ComputeTag(new byte[31], data));

        CryptographicOperations.ZeroMemory(encryptionKey);
        CryptographicOperations.ZeroMemory(macKey);
        CryptographicOperations.ZeroMemory(wrong.EncryptionKey);
        CryptographicOperations.ZeroMemory(wrong.MacKey);
        CryptographicOperations.ZeroMemory(different.EncryptionKey);
        CryptographicOperations.ZeroMemory(different.MacKey);
        Console.WriteLine("Все тесты HKDF и HMAC пройдены.");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition)
            throw new InvalidOperationException($"FileIntegrity: {name}");
    }

    private static void ExpectArgumentException(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Ожидалось исключение ArgumentException.");
    }
}
