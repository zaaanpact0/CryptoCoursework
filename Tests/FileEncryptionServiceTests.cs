using System;
using System.IO;
using System.Security.Cryptography;
using CryptoLibrary;

public static class FileEncryptionServiceTests
{
    public static void Run()
    {
        byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        Random random = new(18);
        foreach (byte algorithm in new byte[] { CipherFactory.Rc5Id, CipherFactory.MacGuffinId })
        {
            foreach (int length in new[] { 0, 1, 7, 8, 9, 15, 16, 17, 100, 1024, 4097 })
            {
                byte[] original = new byte[length];
                random.NextBytes(original);
                byte[] container = FileEncryptionService.Encrypt(original, algorithm, key);
                Check(container.Length == 62 + length + 8 - length % 8, "Размер контейнера");
                Check(EncryptedFileFormat.Parse(container).AlgorithmId == algorithm, "Идентификатор алгоритма");
                Check(FileEncryptionService.Decrypt(container, key).AsSpan().SequenceEqual(original), "Восстановление данных");
            }

            byte[] plaintext = "Hello, RC5!"u8.ToArray();
            byte[] first = FileEncryptionService.Encrypt(plaintext, algorithm, key);
            byte[] second = FileEncryptionService.Encrypt(plaintext, algorithm, key);
            Check(!first.AsSpan().SequenceEqual(second), "Повторное шифрование");
            Check(FileEncryptionService.Decrypt(second, key).AsSpan().SequenceEqual(plaintext), "Восстановление второго контейнера");

            byte[] wrongKey = (byte[])key.Clone();
            wrongKey[0] ^= 1;
            Expect<CryptographicException>(() => FileEncryptionService.Decrypt(first, wrongKey));
            // Изменяем допустимый идентификатор, соль, IV, шифротекст и тег.
            foreach (int offset in new[] { 5, 6, 22, 30, first.Length - 1 })
            {
                byte[] damaged = (byte[])first.Clone();
                damaged[offset] ^= offset == 5 ? (byte)3 : (byte)1;
                Expect<CryptographicException>(() => FileEncryptionService.Decrypt(damaged, key));
            }
            byte[] badMagic = (byte[])first.Clone();
            badMagic[0] ^= 1;
            Expect<InvalidDataException>(() => FileEncryptionService.Decrypt(badMagic, key));
            Expect<InvalidDataException>(() => FileEncryptionService.Decrypt(first[..^1], key));
            Console.WriteLine($"FileEncryptionService + {(algorithm == CipherFactory.Rc5Id ? "RC5" : "MacGuffin")}: OK");
        }

        // Независимо рассчитанный полный контейнер с фиксированными солью и IV.
        byte[] known = Convert.FromHexString(
            "434357310101101112131415161718191A1B1C1D1E1F2021222324252627" +
            "23878D25F2621F77640DDDEAD830317D" +
            "CB09ACDD43C08AF75C020ABD4625A0C1387999E910F0E72700200C65A41313F0");
        Check(FileEncryptionService.Decrypt(known, key).AsSpan().SequenceEqual("Hello, RC5!"u8), "Контрольный контейнер");

        Expect<ArgumentException>(() => FileEncryptionService.Encrypt(new byte[0], CipherFactory.Rc5Id, new byte[15]));
        Expect<ArgumentOutOfRangeException>(() => FileEncryptionService.Encrypt(new byte[0], 99, key));
        Expect<ArgumentException>(() => FileEncryptionService.Decrypt(known, new byte[17]));
        Expect<InvalidDataException>(() => FileEncryptionService.Decrypt(Array.Empty<byte>(), key));
        Expect<ArgumentException>(() => FileEncryptionService.Encrypt(
            new byte[EncryptedFileFormat.MaxPlaintextSize + 1], CipherFactory.Rc5Id, key));

        // Предельный размер проверяем с RC5, чтобы не замедлять все тесты MacGuffin.
        byte[] max = new byte[EncryptedFileFormat.MaxPlaintextSize];
        random.NextBytes(max);
        byte[] maxContainer = FileEncryptionService.Encrypt(max, CipherFactory.Rc5Id, key);
        Check(maxContainer.Length == EncryptedFileFormat.MaxContainerSize, "Максимальный размер контейнера");
        Check(FileEncryptionService.Decrypt(maxContainer, key).AsSpan().SequenceEqual(max), "Восстановление 16 МиБ");
        Console.WriteLine("Все тесты FileEncryptionService пройдены.");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition)
            throw new InvalidOperationException($"FileEncryptionService: {name}");
    }

    private static void Expect<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (Exception ex) when (ex is T) { return; }
        throw new InvalidOperationException($"Ожидалось исключение {typeof(T).Name}.");
    }
}
