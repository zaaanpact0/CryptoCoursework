using System;
using CryptoLibrary;

public static class CipherFactoryTests
{
    public static void Run()
    {
        Check(CipherFactory.Rc5Id == 1 && CipherFactory.MacGuffinId == 2,
            "Неверные идентификаторы алгоритмов.");

        byte[] key = Convert.FromHexString("915F4619BE41B2516355A50110A9CE91");
        byte[] input = Convert.FromHexString("21A5DBEE154B8F6D");
        IBlockCipher rc5 = CipherFactory.Create(1, key);
        Check(rc5 is RC5, "Идентификатор 1 должен выбирать RC5.");
        CheckCipher(rc5, input, "F7C013AC5B2B8952");

        key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        input = Convert.FromHexString("0001020304050607");
        IBlockCipher mac = CipherFactory.Create(2, key);
        Check(mac is MacGuffin, "Идентификатор 2 должен выбирать MacGuffin.");
        CheckCipher(mac, input, "DDD524724DAB18E8");

        foreach (byte id in new byte[] { 0, 3, 255 })
            ExpectException<ArgumentOutOfRangeException>(() => CipherFactory.Create(id, key));

        foreach (byte id in new byte[] { 1, 2 })
        {
            ExpectException<ArgumentException>(() => CipherFactory.Create(id, new byte[15]));
            ExpectException<ArgumentException>(() => CipherFactory.Create(id, new byte[17]));
            ExpectException<ArgumentNullException>(() => CipherFactory.Create(id, null!));
        }

        Console.WriteLine("Все тесты CipherFactory пройдены.");
    }

    private static void CheckCipher(IBlockCipher cipher, byte[] input, string expectedHex)
    {
        Check(cipher.BlockSize == 8 && cipher.KeySize == 16, "Неверные параметры шифра.");
        byte[] encrypted = new byte[cipher.BlockSize];
        byte[] decrypted = new byte[cipher.BlockSize];
        cipher.EncryptBlock(input, encrypted);
        Check(encrypted.AsSpan().SequenceEqual(Convert.FromHexString(expectedHex)),
            "Неверный результат шифрования.");
        cipher.DecryptBlock(encrypted, decrypted);
        Check(decrypted.AsSpan().SequenceEqual(input), "Неверный результат расшифрования.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static void ExpectException<T>(Action action) where T : ArgumentException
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
