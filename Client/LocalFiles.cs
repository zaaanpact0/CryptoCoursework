using CryptoLibrary;

namespace Client;

internal static partial class LocalFiles
{
    public static bool IsValidName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Length <= 255 && name is not "." and not ".." &&
        !name.Any(ch => char.IsControl(ch) || ch is '/' or '\\' or ':');

    public static async Task<byte[]> ReadAsync(string path, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous);
        if (stream.Length > EncryptedFileFormat.MaxPlaintextSize) throw new InvalidDataException("Файл превышает 16 МиБ.");
        using var output = new MemoryStream();
        byte[] buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer.AsMemory(), ct)) != 0)
        {
            if (output.Length + read > EncryptedFileFormat.MaxPlaintextSize) throw new InvalidDataException("Файл превышает 16 МиБ.");
            await output.WriteAsync(buffer.AsMemory(0, read), ct);
        }
        return output.ToArray();
    }
    // Записываем только полностью проверенный открытый текст.
    public static async Task WriteAsync(string path, byte[] data, bool overwrite, CancellationToken ct)
    {
        string full = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(full) ?? throw new IOException("Некорректный путь.");
        string temporary = Path.Combine(directory, "." + Guid.NewGuid().ToString("N") + ".part");
        bool created = false;
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, FileOptions.Asynchronous))
            {
                created = true;
                await stream.WriteAsync(data.AsMemory(), ct);
                await stream.FlushAsync(ct);
            }
            ct.ThrowIfCancellationRequested();
            File.Move(temporary, full, overwrite);
            created = false;
        }
        finally
        {
            if (created) { try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
        }
    }
}
