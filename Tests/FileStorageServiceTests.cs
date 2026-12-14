using CryptoLibrary;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Server.Data;
using Server.Models;
using Server.Services;

public static class FileStorageServiceTests
{
    public static void Run() => RunAsync().GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        string root = Path.Combine(Path.GetTempPath(), "ccw-storage-" + Guid.NewGuid().ToString("N"));
        try
        {
            var database = new StorageDatabase(root);
            database.Initialize();
            database.Initialize();
            var users = new UserRepository(database);
            string owner = Guid.NewGuid().ToString("D");
            string other = Guid.NewGuid().ToString("D");
            Check(users.TryAdd(new User(owner, "first", new byte[16], new byte[32], 600000)), "Первый пользователь");
            Check(users.TryAdd(new User(other, "second", new byte[16], new byte[32], 600000)), "Второй пользователь");
            var repository = new FileRepository(database);
            var storage = new FileStorageService(database, repository, NullLogger<FileStorageService>.Instance);
            var ct = CancellationToken.None;
            byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            byte[] original = "Test file"u8.ToArray();
            foreach (byte algorithm in new[] { CipherFactory.Rc5Id, CipherFactory.MacGuffinId })
            {
                byte[] encrypted = FileEncryptionService.Encrypt(original, algorithm, key);
                var file = await storage.UploadAsync(owner, "пример.txt", new MemoryStream(encrypted), null, ct);
                Check(file.Size == encrypted.Length && Guid.TryParseExact(file.Id, "N", out _), "Метаданные");
                var list = await storage.ListAsync(owner, ct);
                Check(list.Any(f => f.Id == file.Id && f.Path == $"/files/{owner}/{file.Id}.enc"), "Путь и список");
                byte[]? downloaded = await storage.DownloadAsync(owner, file.Id, ct);
                Check(downloaded is not null && downloaded.SequenceEqual(encrypted), "Сохранение байтов");
                Check(FileEncryptionService.Decrypt(downloaded!, key).SequenceEqual(original), "Расшифрование после скачивания");
                Check((await storage.ListAsync(other, ct)).Count == 0, "Изоляция списка");
                Check(await storage.DownloadAsync(other, file.Id, ct) is null, "Чужое скачивание");
                Check(!await storage.DeleteAsync(other, file.Id, ct), "Чужое удаление");
            }
            var files = await storage.ListAsync(owner, ct);
            Check(files.Count == 2 && files[0].Name == files[1].Name && files[0].Id != files[1].Id, "Одинаковые имена");
            string dir = Path.Combine(root, "files", owner);
            foreach (string name in new[] { "../bad", "a/b", "a\\b", "a:b", ".", "..", "\n", new string('a', 256) })
                await Expect(400, () => storage.UploadAsync(owner, name, new MemoryStream(new byte[70]), null, ct));
            await Expect(400, () => storage.UploadAsync(owner, "bad", new MemoryStream(new byte[69]), null, ct));
            await Expect(400, () => storage.UploadAsync(owner, "bad", new MemoryStream(new byte[71]), null, ct));
            await Expect(400, () => storage.UploadAsync(owner, "bad", new MemoryStream(new byte[70]), 78, ct));
            await Expect(413, () => storage.UploadAsync(owner, "big", new MemoryStream(), FileStorageService.MaxContainerSize + 1L, ct));
            await Expect(413, () => storage.UploadAsync(owner, "big", new MemoryStream(new byte[FileStorageService.MaxContainerSize + 1]), null, ct));
            Check(Directory.GetFiles(dir, "*.part").Length == 0 && (await storage.ListAsync(owner, ct)).Count == 2, "Очистка неудачной загрузки");

            // Имитируем прерывание операций до перезапуска сервера.
            string final = Path.Combine(dir, files[0].Id + ".enc");
            string trash = Path.ChangeExtension(final, ".trash");
            File.Move(final, trash);
            string part = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".part");
            string orphan = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".enc");
            string oldTrash = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".trash");
            foreach (string path in new[] { part, orphan, oldTrash }) File.WriteAllBytes(path, new byte[70]);
            database.Initialize();
            storage = new FileStorageService(database, new FileRepository(database), NullLogger<FileStorageService>.Instance);
            storage.Recover();
            Check(File.Exists(final) && !File.Exists(trash) && !File.Exists(part) && !File.Exists(orphan) && !File.Exists(oldTrash), "Восстановление");
            Check((await storage.ListAsync(owner, ct)).Count == 2, "Метаданные после перезапуска");
            foreach (var file in files)
            {
                Check(await storage.DeleteAsync(owner, file.Id, ct), "Удаление владельцем");
                Check(await storage.DownloadAsync(owner, file.Id, ct) is null, "Скачивание удаленного");
                Check(!await storage.DeleteAsync(owner, file.Id, ct), "Повторное удаление");
            }
            Check((await storage.ListAsync(owner, ct)).Count == 0 && Directory.GetFiles(dir).Length == 0, "Пустое хранилище");
            Console.WriteLine("Все тесты FileStorageService пройдены.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    private static async Task Expect(int status, Func<Task> action)
    {
        try { await action(); }
        catch (StorageInputException ex) when (ex.StatusCode == status) { return; }
        throw new InvalidOperationException($"Ожидался отказ {status}.");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition) throw new InvalidOperationException("FileStorageService: " + name);
    }
}
