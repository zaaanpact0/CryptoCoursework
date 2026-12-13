using System;
using System.Security.Cryptography;
using CryptoLibrary;

public static class Pkcs7PaddingTests
{
    public static void Run()
    {
        const int blockSize = 8;

        byte[] input = { 0x48, 0x65, 0x6C, 0x6C, 0x6F };
        byte[] expected = { 0x48, 0x65, 0x6C, 0x6C, 0x6F, 3, 3, 3 };
        Check(Pkcs7Padding.Pad(input, blockSize).AsSpan().SequenceEqual(expected),
            "Неверное дополнение блока Hello.");

        // Проверяем пустые данные, полные и неполные блоки.
        foreach (int length in new[] { 0, 1, 7, 8, 9, 15, 16, 19, 32 })
        {
            byte[] original = new byte[length];
            for (int i = 0; i < length; i++)
                original[i] = (byte)i;

            byte[] padded = Pkcs7Padding.Pad(original, blockSize);
            int paddingLength = blockSize - length % blockSize;
            Check(padded.Length == length + paddingLength, "Неверная длина.");
            for (int i = length; i < padded.Length; i++)
                Check(padded[i] == paddingLength, "Неверный байт дополнения.");
            Check(Pkcs7Padding.Unpad(padded, blockSize).AsSpan().SequenceEqual(original),
                "Исходные данные не восстановлены.");
        }

        ExpectException<CryptographicException>(() => Pkcs7Padding.Unpad(Array.Empty<byte>(), 8));
        ExpectException<CryptographicException>(() => Pkcs7Padding.Unpad(new byte[7], 8));
        ExpectException<CryptographicException>(() => Pkcs7Padding.Unpad(new byte[8], 8));
        ExpectException<CryptographicException>(() => Pkcs7Padding.Unpad(new byte[] { 1, 2, 3, 4, 5, 6, 7, 9 }, 8));
        ExpectException<CryptographicException>(() => Pkcs7Padding.Unpad(new byte[] { 1, 2, 3, 4, 5, 6, 2, 3 }, 8));
        ExpectException<ArgumentOutOfRangeException>(() => Pkcs7Padding.Pad(input, 0));
        ExpectException<ArgumentOutOfRangeException>(() => Pkcs7Padding.Pad(input, 256));
        ExpectException<ArgumentOutOfRangeException>(() => Pkcs7Padding.Unpad(expected, 0));

        Console.WriteLine("Все тесты PKCS#7 пройдены.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void ExpectException<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        throw new Exception($"Ожидалось исключение {typeof(T).Name}.");
    }
}
