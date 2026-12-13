using System;
using System.IO;
using CryptoLibrary;

public static class EncryptedFileFormatTests
{
    public static void Run()
    {
        byte[] salt = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] iv = Convert.FromHexString("1011121314151617");
        byte[] ciphertext = Convert.FromHexString("2021222324252627");
        // Условный тег нужен только для проверки формата, не для аутентификации.
        byte[] tag = Convert.FromHexString("303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F");
        byte[] expected = Convert.FromHexString(
            "434357310101000102030405060708090A0B0C0D0E0F1011121314151617" +
            "2021222324252627303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F");

        byte[] data = EncryptedFileFormat.CreateAuthenticatedData(1, salt, iv, ciphertext);
        byte[] container = EncryptedFileFormat.AppendTag(data, tag);
        Check(container.AsSpan().SequenceEqual(expected), "Неверное расположение полей.");
        Check(container.Length == 70, "Неверный минимальный размер.");
        Check(data.AsSpan().SequenceEqual(container.AsSpan(0, container.Length - 32)),
            "Неверная область вычисления HMAC.");

        foreach (byte id in new byte[] { 1, 2 })
        {
            foreach (int length in new[] { 8, 16, 24, 264 })
            {
                byte[] blocks = new byte[length];
                new Random(18).NextBytes(blocks);
                byte[] bytes = EncryptedFileFormat.AppendTag(
                    EncryptedFileFormat.CreateAuthenticatedData(id, salt, iv, blocks), tag);
                EncryptedFileParts parsed = EncryptedFileFormat.Parse(bytes);
                Check(parsed.AlgorithmId == id, "Неверный алгоритм.");
                Check(parsed.Salt.AsSpan().SequenceEqual(salt), "Неверная соль.");
                Check(parsed.Iv.AsSpan().SequenceEqual(iv), "Неверный IV.");
                Check(parsed.Ciphertext.AsSpan().SequenceEqual(blocks), "Неверный шифротекст.");
                Check(parsed.Tag.AsSpan().SequenceEqual(tag), "Неверный тег.");
                Check(bytes.Length == 62 + length, "Неверная длина контейнера.");
            }
        }

        foreach (int offset in new[] { 0, 4, 5 })
        {
            byte[] damaged = (byte[])container.Clone();
            damaged[offset] = 255;
            Expect<InvalidDataException>(() => EncryptedFileFormat.Parse(damaged));
        }
        foreach (int length in new[] { 0, 62, 69, 71, EncryptedFileFormat.MaxContainerSize + 8 })
            Expect<InvalidDataException>(() => EncryptedFileFormat.Parse(new byte[length]));
        Expect<ArgumentException>(() => EncryptedFileFormat.CreateAuthenticatedData(1, new byte[15], iv, ciphertext));
        Expect<ArgumentException>(() => EncryptedFileFormat.CreateAuthenticatedData(1, salt, new byte[9], ciphertext));
        Expect<ArgumentException>(() => EncryptedFileFormat.CreateAuthenticatedData(1, salt, iv, Array.Empty<byte>()));
        Expect<ArgumentException>(() => EncryptedFileFormat.CreateAuthenticatedData(1, salt, iv, new byte[9]));
        Expect<ArgumentOutOfRangeException>(() => EncryptedFileFormat.CreateAuthenticatedData(3, salt, iv, ciphertext));
        Expect<ArgumentException>(() => EncryptedFileFormat.AppendTag(data, new byte[31]));
        Expect<InvalidDataException>(() => EncryptedFileFormat.AppendTag(new byte[38], tag));

        // Граница ограничения: полный файл 16 МиБ плюс блок дополнения.
        byte[] maxData = EncryptedFileFormat.CreateAuthenticatedData(2, salt, iv,
            new byte[EncryptedFileFormat.MaxPlaintextSize + 8]);
        byte[] maxContainer = EncryptedFileFormat.AppendTag(maxData, tag);
        Check(maxContainer.Length == 16_777_286, "Неверный максимальный размер.");
        Check(EncryptedFileFormat.Parse(maxContainer).Ciphertext.Length == 16_777_224,
            "Не удалось разобрать максимальный контейнер.");
        Console.WriteLine("Все тесты EncryptedFileFormat пройдены.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static void Expect<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Ожидалось исключение {typeof(T).Name}.");
    }
}
