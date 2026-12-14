using CryptoLibrary;

Pkcs7PaddingTests.Run();
CbcModeTests.Run();
CipherFactoryTests.Run();
EncryptedFileFormatTests.Run();
FileIntegrityTests.Run();
FileEncryptionServiceTests.Run();
PasswordHasherTests.Run();
TokenServiceTests.Run();
FileStorageServiceTests.Run();

(string Key, string Plaintext, string Ciphertext)[] vectors =
[
    ("00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D"),
    ("915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952"),
    ("783348E75AEB0F2FD7B169BB8DC16787", "F7C013AC5B2B8952", "2F42B3B70369FC92"),
    ("DC49DB1375A5584F6485B413B5F12BAF", "2F42B3B70369FC92", "65C178B284D197CC"),
    ("5269F149D41BA0152497574D7F153125", "65C178B284D197CC", "EB44E415DA319824")
];

int passed = 0;
foreach (var vector in vectors)
{
    IBlockCipher cipher = new RC5(Convert.FromHexString(vector.Key));
    byte[] plaintext = Convert.FromHexString(vector.Plaintext);
    byte[] expected = Convert.FromHexString(vector.Ciphertext);
    byte[] encrypted = new byte[cipher.BlockSize];
    byte[] decrypted = new byte[cipher.BlockSize];

    cipher.EncryptBlock(plaintext, encrypted);
    AssertEqual(expected, encrypted, $"Шифрование, пример {passed + 1}");
    cipher.DecryptBlock(expected, decrypted);
    AssertEqual(plaintext, decrypted, $"Расшифрование, пример {passed + 1}");

    passed++;
    Console.WriteLine($"Пример {passed}: OK ({Convert.ToHexString(encrypted)})");
}

Random random = new(18);
for (int i = 0; i < 100; i++)
{
    byte[] key = new byte[16];
    byte[] plaintext = new byte[8];
    random.NextBytes(key);
    random.NextBytes(plaintext);
    IBlockCipher cipher = new RC5(key);
    byte[] block = (byte[])plaintext.Clone();
    cipher.EncryptBlock(block, block);
    cipher.DecryptBlock(block, block);
    AssertEqual(plaintext, block, $"Обратимость, пример {i + 1}");
}
Console.WriteLine("100 проверок обратимости: OK");

IBlockCipher valid = new RC5(new byte[16]);
ExpectArgumentException(() => new RC5(new byte[15]));
ExpectArgumentException(() => new RC5(new byte[17]));
ExpectArgumentException(() => valid.EncryptBlock(new byte[7], new byte[8]));
ExpectArgumentException(() => valid.EncryptBlock(new byte[8], new byte[9]));
ExpectArgumentException(() => valid.DecryptBlock(new byte[9], new byte[8]));
ExpectArgumentException(() => valid.DecryptBlock(new byte[8], new byte[7]));
Console.WriteLine("6 проверок некорректных размеров: OK");
Console.WriteLine("Все тесты RC5 пройдены.");


Console.WriteLine("\nMacGuffin:");
(string Key, string Plaintext, string Ciphertext)[] macVectors =
[
    ("00000000000000000000000000000000", "0000000000000000", "A560AE037FDC2DB4"),
    ("000102030405060708090A0B0C0D0E0F", "0001020304050607", "DDD524724DAB18E8"),
    ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "438718F43A614B82"),
];
foreach (var vector in macVectors)
{
    IBlockCipher cipher = new MacGuffin(Convert.FromHexString(vector.Key));
    byte[] plaintext = Convert.FromHexString(vector.Plaintext);
    byte[] expected = Convert.FromHexString(vector.Ciphertext);
    byte[] encrypted = new byte[cipher.BlockSize];
    byte[] decrypted = new byte[cipher.BlockSize];
    cipher.EncryptBlock(plaintext, encrypted);
    AssertEqual(expected, encrypted, "MacGuffin: шифрование");
    cipher.DecryptBlock(expected, decrypted);
    AssertEqual(plaintext, decrypted, "MacGuffin: расшифрование");
    Console.WriteLine($"MacGuffin: OK ({Convert.ToHexString(encrypted)})");
}

for (int i = 0; i < 100; i++)
{
    byte[] key = new byte[16];
    byte[] plaintext = new byte[8];
    random.NextBytes(key);
    random.NextBytes(plaintext);
    IBlockCipher cipher = new MacGuffin(key);
    byte[] block = (byte[])plaintext.Clone();
    cipher.EncryptBlock(block, block);
    cipher.DecryptBlock(block, block);
    AssertEqual(plaintext, block, $"MacGuffin: обратимость, пример {i + 1}");
}
Console.WriteLine("100 проверок обратимости MacGuffin: OK");
IBlockCipher mac = new MacGuffin(new byte[16]);
ExpectArgumentException(() => new MacGuffin(new byte[15]));
ExpectArgumentException(() => new MacGuffin(new byte[17]));
ExpectArgumentException(() => mac.EncryptBlock(new byte[7], new byte[8]));
ExpectArgumentException(() => mac.EncryptBlock(new byte[8], new byte[9]));
ExpectArgumentException(() => mac.DecryptBlock(new byte[9], new byte[8]));
ExpectArgumentException(() => mac.DecryptBlock(new byte[8], new byte[7]));
Console.WriteLine("6 проверок некорректных размеров MacGuffin: OK");
Console.WriteLine("Все тесты MacGuffin пройдены.");

static void AssertEqual(byte[] expected, byte[] actual, string name)
{
    if (!expected.AsSpan().SequenceEqual(actual))
        throw new InvalidOperationException($"{name}: ожидалось {Convert.ToHexString(expected)}, получено {Convert.ToHexString(actual)}");
}

static void ExpectArgumentException(Action action)
{
    try
    {
        action();
    }
    catch (ArgumentException)
    {
        return;
    }
    throw new InvalidOperationException("Ожидалось исключение ArgumentException.");
}
