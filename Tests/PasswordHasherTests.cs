using Server.Services;

public static class PasswordHasherTests
{
    public static void Run()
    {
        const string password = "TestPassword18!";
        var first = PasswordHasher.HashPassword(password);
        var second = PasswordHasher.HashPassword(password);

        Check(first.Salt.Length == 16 && first.PasswordHash.Length == 32 &&
              first.Iterations == 600_000, "Размеры и число итераций");
        Check(!first.Salt.AsSpan().SequenceEqual(second.Salt), "Случайная соль");
        Check(!first.PasswordHash.AsSpan().SequenceEqual(second.PasswordHash), "Различные хеши");
        Check(PasswordHasher.VerifyPassword(password, first.Salt, first.PasswordHash, first.Iterations),
              "Правильный пароль");
        Check(!PasswordHasher.VerifyPassword("WrongPassword18!", first.Salt, first.PasswordHash, first.Iterations),
              "Неправильный пароль");
        Check(!PasswordHasher.VerifyPassword(password, second.Salt, first.PasswordHash, first.Iterations),
              "Неправильная соль");

        // Независимо рассчитанный контрольный пример PBKDF2-HMAC-SHA-256.
        byte[] salt = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] hash = Convert.FromHexString("3CB303680B7C1CC3285965C278313AD35D3583D6A8B2FDE1232ACB81EE5DFA9B");
        Check(PasswordHasher.VerifyPassword(password, salt, hash, 600_000), "Контрольный пример PBKDF2");
        Check(!PasswordHasher.VerifyPassword(password, salt, hash, 1), "Неправильное число итераций");
        Check(!PasswordHasher.VerifyPassword(password, salt, hash, 0), "Некорректное число итераций");
        Check(!PasswordHasher.VerifyPassword(password, new byte[15], hash, 600_000), "Некорректная длина соли");
        Check(!PasswordHasher.VerifyPassword(password, salt, new byte[31], 600_000), "Некорректная длина хеша");
        Check(!PasswordHasher.VerifyPassword(null, salt, hash, 600_000), "Отсутствующий пароль");

        const string unicodePassword = " Пароль18 ";
        var unicode = PasswordHasher.HashPassword(unicodePassword);
        Check(PasswordHasher.VerifyPassword(unicodePassword, unicode.Salt, unicode.PasswordHash, unicode.Iterations),
              "Пароль с Unicode и пробелами");
        Check(!PasswordHasher.VerifyPassword(unicodePassword.Trim(), unicode.Salt, unicode.PasswordHash, unicode.Iterations),
              "Пароль не обрезается");
        ExpectArgumentException(() => PasswordHasher.HashPassword("1234567"));
        ExpectArgumentException(() => PasswordHasher.HashPassword(new string('a', 129)));

        Console.WriteLine("Все тесты PasswordHasher пройдены.");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition)
            throw new InvalidOperationException($"PasswordHasher: {name}");
    }

    private static void ExpectArgumentException(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("PasswordHasher: ожидалось исключение ArgumentException.");
    }
}
