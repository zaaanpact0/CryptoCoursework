using System;

namespace CryptoLibrary;

public static class CipherFactory
{
    // Идентификаторы алгоритмов в заголовке зашифрованного файла.
    public const byte Rc5Id = 1;
    public const byte MacGuffinId = 2;

    public static IBlockCipher Create(byte algorithmId, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        return algorithmId switch
        {
            Rc5Id => new RC5(key),
            MacGuffinId => new MacGuffin(key),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithmId),
                algorithmId, "Неизвестный алгоритм шифрования.")
        };
    }
}
