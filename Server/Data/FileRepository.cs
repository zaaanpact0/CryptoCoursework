using Microsoft.Data.Sqlite;
using Server.Models;

namespace Server.Data;

public sealed class FileRepository(StorageDatabase database)
{
    public void Add(StoredFile file)
    {
        using var connection = database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Files (Id, OwnerId, Name, Size)
            VALUES ($id, $owner, $name, $size);
            """;
        command.Parameters.AddWithValue("$id", file.Id);
        command.Parameters.AddWithValue("$owner", file.OwnerId);
        command.Parameters.AddWithValue("$name", file.Name);
        command.Parameters.AddWithValue("$size", file.Size);
        command.ExecuteNonQuery();
    }

    public StoredFile? Find(string ownerId, string id)
    {
        using var connection = database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, OwnerId, Name, Size FROM Files
            WHERE OwnerId = $owner AND Id = $id;
            """;
        command.Parameters.AddWithValue("$owner", ownerId);
        command.Parameters.AddWithValue("$id", id);
        using var reader = command.ExecuteReader();
        return reader.Read() ? Read(reader) : null;
    }

    public List<StoredFile> List(string ownerId)
    {
        using var connection = database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, OwnerId, Name, Size FROM Files
            WHERE OwnerId = $owner ORDER BY Name, Id;
            """;
        command.Parameters.AddWithValue("$owner", ownerId);
        return ReadAll(command);
    }

    public bool Delete(string ownerId, string id)
    {
        using var connection = database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM Files WHERE OwnerId = $owner AND Id = $id;";
        command.Parameters.AddWithValue("$owner", ownerId);
        command.Parameters.AddWithValue("$id", id);
        return command.ExecuteNonQuery() == 1;
    }

    // Только для восстановления при старте сервера, не для HTTP-маршрутов.
    public List<StoredFile> ListAll()
    {
        using var connection = database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, OwnerId, Name, Size FROM Files;";
        return ReadAll(command);
    }

    private static StoredFile Read(SqliteDataReader reader) =>
        new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetInt64(3));

    private static List<StoredFile> ReadAll(SqliteCommand command)
    {
        using var reader = command.ExecuteReader();
        var files = new List<StoredFile>();
        while (reader.Read()) files.Add(Read(reader));
        return files;
    }
}
