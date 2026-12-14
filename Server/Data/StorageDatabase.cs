using Microsoft.Data.Sqlite;

namespace Server.Data;

public sealed class StorageDatabase
{
    public string DataRoot { get; }
    public string DatabasePath { get; }
    private readonly string _connectionString;

    public StorageDatabase(string dataRoot)
    {
        DataRoot = Path.GetFullPath(dataRoot);
        DatabasePath = Path.Combine(DataRoot, "storage.db");
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            ForeignKeys = true,
            DefaultTimeout = 5
        }.ToString();
    }

    public void Initialize()
    {
        Directory.CreateDirectory(DataRoot);
        Directory.CreateDirectory(Path.Combine(DataRoot, "files"));

        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Users (
                Id TEXT NOT NULL PRIMARY KEY,
                Login TEXT NOT NULL UNIQUE,
                Salt BLOB NOT NULL,
                PasswordHash BLOB NOT NULL,
                Iterations INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS Files (
                Id TEXT NOT NULL PRIMARY KEY,
                OwnerId TEXT NOT NULL REFERENCES Users(Id),
                Name TEXT NOT NULL,
                Size INTEGER NOT NULL CHECK (Size >= 70 AND Size <= 16777286)
            );
            CREATE INDEX IF NOT EXISTS IX_Files_OwnerId ON Files(OwnerId);
            """;
        command.ExecuteNonQuery();
    }

    // Каждая операция получает отдельное соединение с базой.
    public SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            connection.Open();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
