namespace Server.Models;

// Запись в SQLite; имя исходного файла не является физическим путем.
public sealed record StoredFile(string Id, string OwnerId, string Name, long Size)
{
    public FileInfoResponse ToResponse() =>
        new(Id, Name, $"/files/{OwnerId}/{Id}.enc", Size);
}

// Только эти поля передаются клиенту.
public sealed record FileInfoResponse(string Id, string Name, string Path, long Size);
