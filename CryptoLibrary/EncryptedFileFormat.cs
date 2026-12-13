using System;
using System.IO;

namespace CryptoLibrary;

// Поля разобранного контейнера. Разбор не подтверждает подлинность данных.
public sealed record EncryptedFileParts(
    byte AlgorithmId, byte[] Salt, byte[] Iv, byte[] Ciphertext, byte[] Tag);

public static class EncryptedFileFormat
{
    public const byte Version = 1;
    public const int SaltSize = 16;
    public const int IvSize = 8;
    public const int TagSize = 32;
    public const int HeaderSize = 30;
    public const int BlockSize = 8;
    public const int MaxPlaintextSize = 16 * 1024 * 1024;
    public const int MinContainerSize = HeaderSize + BlockSize + TagSize;
    public const int MaxContainerSize = HeaderSize + MaxPlaintextSize + BlockSize + TagSize;

    private static ReadOnlySpan<byte> Magic => "CCW1"u8;

    // Формируем именно те байты, от которых позднее вычисляется HMAC.
    public static byte[] CreateAuthenticatedData(byte algorithmId,
        ReadOnlySpan<byte> salt, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> ciphertext)
    {
        if (!IsKnownAlgorithm(algorithmId))
            throw new ArgumentOutOfRangeException(nameof(algorithmId));
        if (salt.Length != SaltSize)
            throw new ArgumentException("Соль должна содержать 16 байтов.", nameof(salt));
        if (iv.Length != IvSize)
            throw new ArgumentException("IV должен содержать 8 байтов.", nameof(iv));
        if (!IsValidCiphertextLength(ciphertext.Length))
            throw new ArgumentException("Некорректная длина шифротекста.", nameof(ciphertext));

        byte[] data = new byte[HeaderSize + ciphertext.Length];
        Magic.CopyTo(data);
        data[4] = Version;
        data[5] = algorithmId;
        salt.CopyTo(data.AsSpan(6, SaltSize));
        iv.CopyTo(data.AsSpan(22, IvSize));
        ciphertext.CopyTo(data.AsSpan(HeaderSize));
        return data;
    }

    // Добавляем уже вычисленный тег. Ключи в контейнер не записываются.
    public static byte[] AppendTag(ReadOnlySpan<byte> data, ReadOnlySpan<byte> tag)
    {
        if (tag.Length != TagSize)
            throw new ArgumentException("Тег HMAC должен содержать 32 байта.", nameof(tag));
        ValidateAuthenticatedData(data);

        byte[] container = new byte[data.Length + TagSize];
        data.CopyTo(container);
        tag.CopyTo(container.AsSpan(data.Length));
        return container;
    }

    public static EncryptedFileParts Parse(ReadOnlySpan<byte> container)
    {
        if (container.Length < MinContainerSize || container.Length > MaxContainerSize)
            throw new InvalidDataException("Недопустимый размер контейнера.");

        ReadOnlySpan<byte> data = container[..^TagSize];
        ValidateAuthenticatedData(data);

        return new EncryptedFileParts(
            data[5],
            data.Slice(6, SaltSize).ToArray(),
            data.Slice(22, IvSize).ToArray(),
            data[HeaderSize..].ToArray(),
            container[^TagSize..].ToArray());
    }

    private static void ValidateAuthenticatedData(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize + BlockSize ||
            data.Length > MaxContainerSize - TagSize ||
            !IsValidCiphertextLength(data.Length - HeaderSize))
            throw new InvalidDataException("Некорректная длина шифротекста.");
        if (!data[..4].SequenceEqual(Magic))
            throw new InvalidDataException("Неизвестный формат файла.");
        if (data[4] != Version)
            throw new InvalidDataException("Неподдерживаемая версия формата.");
        if (!IsKnownAlgorithm(data[5]))
            throw new InvalidDataException("Неизвестный алгоритм шифрования.");
    }

    private static bool IsKnownAlgorithm(byte id) =>
        id == CipherFactory.Rc5Id || id == CipherFactory.MacGuffinId;

    private static bool IsValidCiphertextLength(int length) =>
        length >= BlockSize && length <= MaxPlaintextSize + BlockSize &&
        length % BlockSize == 0;
}
