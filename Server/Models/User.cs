namespace Server.Models;

// Запись пользователя в базе. Исходный пароль здесь не хранится.
public sealed record User(
    string Id,
    string Login,
    byte[] Salt,
    byte[] PasswordHash,
    int Iterations);
