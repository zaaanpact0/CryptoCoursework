using System;
using System.Security.Cryptography;
using CryptoLibrary;

public static class CbcModeTests
{
    public static void Run()
    {
        byte[] key = new byte[16];
        byte[] iv = Convert.FromHexString("1011121314151617");
        byte[] input = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] expected = Convert.FromHexString("7277CD5FD6967581581938840C90250C2BE3BE5651A19482");
        var rc5 = new CbcMode(new RC5(key));

        // Контрольный пример рассчитан отдельно по формулам RC5 и CBC.
        Check(rc5.Encrypt(input, iv).AsSpan().SequenceEqual(expected), "RC5-CBC: неверный шифротекст.");
        Check(rc5.Decrypt(expected, iv).AsSpan().SequenceEqual(input), "RC5-CBC: неверное расшифрование.");

        var mac = new CbcMode(new MacGuffin(key));
        byte[] macEncrypted = mac.Encrypt(new byte[8], new byte[8]);
        Check(macEncrypted.AsSpan(0, 8).SequenceEqual(Convert.FromHexString("A560AE037FDC2DB4")),
            "MacGuffin-CBC: неверный первый блок.");

        CheckCipher(new RC5(key));
        Console.WriteLine("CBC + RC5: OK");
        CheckCipher(new MacGuffin(key));
        Console.WriteLine("CBC + MacGuffin: OK");
        Console.WriteLine("Все тесты CBC пройдены.");
    }

    private static void CheckCipher(IBlockCipher cipher)
    {
        int size = cipher.BlockSize;
        var mode = new CbcMode(cipher);
        byte[] iv = new byte[size];
        byte[] anotherIv = new byte[size];
        anotherIv[0] = 1;
        Random random = new(18);

        foreach (int length in new[] { 0, 1, 7, 8, 9, 15, 16, 19, 32, 257 })
        {
            byte[] plaintext = new byte[length];
            random.NextBytes(plaintext);
            byte[] encrypted = mode.Encrypt(plaintext, iv);
            Check(encrypted.Length == (length / size + 1) * size, "Неверная длина шифротекста.");
            Check(mode.Decrypt(encrypted, iv).AsSpan().SequenceEqual(plaintext), "Данные не восстановлены.");
        }

        byte[] repeated = new byte[2 * size];
        byte[] first = mode.Encrypt(repeated, iv);
        byte[] second = mode.Encrypt(repeated, anotherIv);
        Check(!first.AsSpan(0, size).SequenceEqual(second.AsSpan(0, size)), "Разные IV дали одинаковый первый блок.");
        Check(mode.Decrypt(second, anotherIv).AsSpan().SequenceEqual(repeated), "Неверное восстановление со вторым IV.");
        Check(iv.AsSpan().SequenceEqual(new byte[size]), "IV изменился при обработке.");

        ExpectException<ArgumentException>(() => mode.Encrypt(repeated, new byte[size - 1]));
        ExpectException<ArgumentException>(() => mode.Decrypt(first, new byte[size + 1]));
        ExpectException<ArgumentException>(() => mode.Decrypt(Array.Empty<byte>(), iv));
        ExpectException<ArgumentException>(() => mode.Decrypt(new byte[size + 1], iv));

        // Полный блок дополнения: изменяем предыдущий шифроблок так,
        // чтобы последний байт расшифрованного дополнения стал нулём.
        byte[] damaged = mode.Encrypt(new byte[size], iv);
        damaged[size - 1] ^= (byte)size;
        ExpectException<CryptographicException>(() => mode.Decrypt(damaged, iv));
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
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
        throw new InvalidOperationException($"Ожидалось исключение {typeof(T).Name}.");
    }
}
