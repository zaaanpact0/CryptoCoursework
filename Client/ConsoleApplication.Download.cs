using CryptoLibrary;
using System.Security.Cryptography;

namespace Client;

public sealed partial class ConsoleApplication
{
    private static async Task DownloadAsync(ApiClient api, CancellationToken ct)
    {
        var file = await SelectFileAsync(api, ct);
        if (file is null) return;
        if (!LocalFiles.IsValidName(file.Name)) { Console.WriteLine("Сервер вернул недопустимое имя файла."); return; }
        byte[] container = await api.DownloadAsync(file.Id, ct);
        var parts = EncryptedFileFormat.Parse(container);
        Console.WriteLine("Алгоритм контейнера: " + (parts.AlgorithmId == CipherFactory.Rc5Id ? "RC5" : "MacGuffin"));
        byte[]? key = await ReadKeyAsync(ct);
        if (key is null) return;
        try
        {
            byte[] plaintext;
            try { plaintext = FileEncryptionService.Decrypt(container, key); }
            catch (CryptographicException) { Console.WriteLine("Неверный ключ или повреждённый контейнер. Файл не записан."); return; }
            try
            {
                string target = await ConsoleInput.ReadAsync($"Путь для сохранения (Enter — {file.Name}): ", ct);
                if (target.Length == 0) target = file.Name;
                target = Path.GetFullPath(target);
                if (Directory.Exists(target)) target = Path.Combine(target, file.Name);
                bool overwrite = File.Exists(target);
                if (overwrite && (await ConsoleInput.ReadAsync("Файл существует. Перезаписать? (y/N): ", ct)).Trim().ToLowerInvariant() != "y")
                { Console.WriteLine("Сохранение отменено."); return; }
                await LocalFiles.WriteAsync(target, plaintext, overwrite, ct);
                Console.WriteLine($"Файл восстановлен: {target}; {plaintext.Length} байт.");
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task<ApiClient.RemoteFile?> SelectFileAsync(ApiClient api, CancellationToken ct)
    {
        var files = await api.ListAsync(ct);
        ShowFiles(files);
        if (files.Length == 0) return null;
        string id = (await ConsoleInput.ReadAsync("ID файла (Enter — отмена): ", ct)).Trim();
        if (id.Length == 0) return null;
        if (!Guid.TryParseExact(id, "N", out var guid)) { Console.WriteLine("Некорректный ID файла."); return null; }
        var file = files.FirstOrDefault(f => string.Equals(f.Id, guid.ToString("N"), StringComparison.OrdinalIgnoreCase));
        if (file is null) Console.WriteLine("Файл не найден в списке.");
        return file;
    }

    private static void ShowFiles(ApiClient.RemoteFile[] files)
    {
        Console.WriteLine($"Всего файлов: {files.Length}");
        foreach (var file in files)
            Console.WriteLine($"ID: {file.Id}\n  Имя: {file.Name}\n  Путь: {file.Path}\n  Размер: {file.Size} байт");
    }
}
