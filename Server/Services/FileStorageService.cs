using Server.Data;
using Server.Models;

namespace Server.Services;

public sealed class StorageInputException(int statusCode, string message) : Exception(message)
{
    public int StatusCode { get; } = statusCode;
}

public sealed class FileStorageService(
    StorageDatabase database, FileRepository repository, ILogger<FileStorageService> logger)
{
    public const int MinContainerSize = 70;
    public const int MaxContainerSize = 16 * 1024 * 1024 + 70;
    private readonly string _root = Path.Combine(database.DataRoot, "files");
    private readonly SemaphoreSlim _gate = new(1, 1);

    public static bool IsValidName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Length <= 255 &&
        name is not ("." or "..") &&
        !name.Any(ch => char.IsControl(ch) || ch is '/' or '\\' or ':');

    public static bool IsValidSize(long size) =>
        size >= MinContainerSize && size <= MaxContainerSize && (size - 62) % 8 == 0;

    public async Task<StoredFile> UploadAsync(string ownerId, string name, Stream body,
        long? contentLength, CancellationToken ct)
    {
        if (!IsValidName(name)) throw new StorageInputException(400, "Некорректное имя файла.");
        if (contentLength > MaxContainerSize) throw new StorageInputException(413, "Файл слишком большой.");
        if (contentLength.HasValue && !IsValidSize(contentLength.Value))
            throw new StorageInputException(400, "Некорректный размер контейнера.");

        await _gate.WaitAsync(ct);
        try
        {
            string id = Guid.NewGuid().ToString("N");
            string final = PhysicalPath(ownerId, id);
            string part = Path.ChangeExtension(final, ".part");
            Directory.CreateDirectory(Path.GetDirectoryName(final)!);
            long size = 0;
            bool moved = false;
            bool saved = false;
            try
            {
                await using (var output = new FileStream(part, FileMode.CreateNew, FileAccess.Write,
                    FileShare.None, 65536, FileOptions.Asynchronous))
                {
                    var buffer = new byte[65536];
                    int count;
                    while ((count = await body.ReadAsync(buffer.AsMemory(), ct)) != 0)
                    {
                        size += count;
                        if (size > MaxContainerSize)
                            throw new StorageInputException(413, "Файл слишком большой.");
                        await output.WriteAsync(buffer.AsMemory(0, count), ct);
                    }
                    if (!IsValidSize(size) || (contentLength.HasValue && size != contentLength.Value))
                        throw new StorageInputException(400, "Некорректный размер контейнера.");
                    await output.FlushAsync(ct);
                }
                ct.ThrowIfCancellationRequested();
                File.Move(part, final);
                moved = true;
                var file = new StoredFile(id, ownerId, name, size);
                // После начала фиксации не прерываем пару операций отменой HTTP-запроса.
                repository.Add(file);
                saved = true;
                return file;
            }
            finally
            {
                TryDelete(part);
                if (moved && !saved) TryDelete(final);
            }
        }
        finally { _gate.Release(); }
    }

    public async Task<List<FileInfoResponse>> ListAsync(string ownerId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try { return repository.List(ownerId).Select(f => f.ToResponse()).ToList(); }
        finally { _gate.Release(); }
    }

    public async Task<byte[]?> DownloadAsync(string ownerId, string id, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var file = repository.Find(ownerId, id);
            if (file is null) return null;
            string path = PhysicalPath(file.OwnerId, file.Id);
            if (!IsValidSize(file.Size)) throw new IOException("Некорректный размер в базе.");
            await using var input = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.Read, 65536, FileOptions.Asynchronous);
            if (input.Length != file.Size) throw new IOException("Размер файла не совпадает с базой.");
            byte[] data = new byte[(int)file.Size];
            await input.ReadExactlyAsync(data.AsMemory(), ct);
            if (input.ReadByte() != -1) throw new IOException("Размер файла изменился.");
            return data;
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> DeleteAsync(string ownerId, string id, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var file = repository.Find(ownerId, id);
            if (file is null) return false;
            string final = PhysicalPath(file.OwnerId, file.Id);
            string trash = Path.ChangeExtension(final, ".trash");
            ct.ThrowIfCancellationRequested();
            File.Move(final, trash);
            try
            {
                if (!repository.Delete(ownerId, id)) throw new IOException("Запись исчезла при удалении.");
            }
            catch
            {
                File.Move(trash, final);
                throw;
            }
            // Если очистка не удалась, .trash будет удален при следующем запуске.
            TryDelete(trash);
            return true;
        }
        finally { _gate.Release(); }
    }

    // Вызывается до запуска HTTP-сервера; единственный процесс владеет хранилищем.
    public void Recover()
    {
        var known = repository.ListAll().ToDictionary(f => PhysicalPath(f.OwnerId, f.Id),
            StringComparer.Ordinal);
        foreach (string dir in Directory.EnumerateDirectories(_root))
        {
            if (!IsOwnerId(Path.GetFileName(dir))) continue;
            foreach (string path in Directory.GetFiles(dir))
            {
                string ext = Path.GetExtension(path);
                if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out _)) continue;
                string final = Path.ChangeExtension(path, ".enc");
                bool exists = known.ContainsKey(final);
                if (ext == ".part" || (ext == ".enc" && !exists))
                    File.Delete(path);
                else if (ext == ".trash")
                {
                    if (exists && !File.Exists(final)) File.Move(path, final);
                    else File.Delete(path);
                }
            }
        }
        foreach (var entry in known)
            if (!File.Exists(entry.Key) || new System.IO.FileInfo(entry.Key).Length != entry.Value.Size)
                logger.LogError("Отсутствует или поврежден файл {FileId}.", entry.Value.Id);
    }

    private static bool IsOwnerId(string id) =>
        Guid.TryParseExact(id, "D", out _) || Guid.TryParseExact(id, "N", out _);

    private string PhysicalPath(string ownerId, string id)
    {
        // В пути только GUID, полученные из токена или базы, а не имя пользователя.
        if (!IsOwnerId(ownerId) || !Guid.TryParseExact(id, "N", out _))
            throw new IOException("Некорректный идентификатор хранилища.");
        return Path.Combine(_root, ownerId, id + ".enc");
    }

    private void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (IOException ex) { logger.LogWarning(ex, "Не удалось очистить временный объект."); }
        catch (UnauthorizedAccessException ex) { logger.LogWarning(ex, "Не удалось очистить временный объект."); }
    }
}
