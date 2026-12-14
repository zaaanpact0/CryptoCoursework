using Microsoft.Data.Sqlite;
using Server.Models;

namespace Server.Data;

public sealed class UserRepository
{
    private readonly StorageDatabase _database;

    public UserRepository(StorageDatabase database)
    {
        _database = database;
    }

    // Логин уже проверен и приведён к нижнему регистру вызывающим кодом.
    // false означает, что такой логин занят; другие ошибки не скрываем.
    public bool TryAdd(User user)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Users (Id, Login, Salt, PasswordHash, Iterations)
            VALUES ($id, $login, $salt, $hash, $iterations)
            ON CONFLICT(Login) DO NOTHING;
            """;
        command.Parameters.AddWithValue("$id", user.Id);
        command.Parameters.AddWithValue("$login", user.Login);
        command.Parameters.Add("$salt", SqliteType.Blob).Value = user.Salt;
        command.Parameters.Add("$hash", SqliteType.Blob).Value = user.PasswordHash;
        command.Parameters.AddWithValue("$iterations", user.Iterations);
        return command.ExecuteNonQuery() == 1;
    }

    public User? FindByLogin(string login)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, Login, Salt, PasswordHash, Iterations
            FROM Users WHERE Login = $login;
            """;
        command.Parameters.AddWithValue("$login", login);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;

        return new User(
            reader.GetString(0),
            reader.GetString(1),
            (byte[])reader.GetValue(2),
            (byte[])reader.GetValue(3),
            reader.GetInt32(4));
    }
}
