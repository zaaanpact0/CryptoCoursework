using System;
using System.Security.Cryptography;

namespace CryptoLibrary;

public static class Pkcs7Padding
{
    // Дополняем данные до целого числа блоков.
    public static byte[] Pad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidateBlockSize(blockSize);

        int paddingLength = blockSize - data.Length % blockSize;
        byte[] result = new byte[checked(data.Length + paddingLength)];

        data.CopyTo(result);
        result.AsSpan(data.Length).Fill((byte)paddingLength);

        return result;
    }

    // Проверяем дополнение и возвращаем исходные данные.
    public static byte[] Unpad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidateBlockSize(blockSize);

        if (data.IsEmpty || data.Length % blockSize != 0)
            throw new CryptographicException("Некорректное дополнение PKCS#7.");

        int paddingLength = data[^1];
        if (paddingLength == 0 || paddingLength > blockSize)
            throw new CryptographicException("Некорректное дополнение PKCS#7.");

        // Все байты дополнения должны содержать его длину.
        for (int i = data.Length - paddingLength; i < data.Length; i++)
        {
            if (data[i] != paddingLength)
                throw new CryptographicException("Некорректное дополнение PKCS#7.");
        }

        return data[..(data.Length - paddingLength)].ToArray();
    }

    private static void ValidateBlockSize(int blockSize)
    {
        // Длина дополнения хранится в одном байте.
        if (blockSize < 1 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize),
                "Размер блока должен быть от 1 до 255 байт.");
    }
}
