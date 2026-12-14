using System.Security.Cryptography;

namespace Server.Services;

public static class PasswordHasher
{
    public const int SaltSize = 16;
    public const int HashSize = 32;
    public const int Iterations = 600_000;
    public const int MinPasswordLength = 8;
    public const int MaxPasswordLength = 128;

    // Для каждой новой учетной записи создается собственная случайная соль.
    public static (byte[] Salt, byte[] PasswordHash, int Iterations) HashPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (!IsValidPasswordLength(password))
            throw new ArgumentException("Пароль должен содержать от 8 до 128 символов.", nameof(password));

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);
        return (salt, hash, Iterations);
    }

    // Используем параметры, сохраненные в базе при регистрации.
    public static bool VerifyPassword(string? password, byte[]? salt, byte[]? expectedHash, int iterations)
    {
        if (password is null || !IsValidPasswordLength(password) ||
            salt is null || salt.Length != SaltSize ||
            expectedHash is null || expectedHash.Length != HashSize || iterations <= 0)
            return false;

        byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, iterations, HashAlgorithmName.SHA256, HashSize);
        try
        {
            // Сравнение не прекращается при первом несовпадающем байте.
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actualHash);
        }
    }

    private static bool IsValidPasswordLength(string password) =>
        password.Length >= MinPasswordLength && password.Length <= MaxPasswordLength;
}
