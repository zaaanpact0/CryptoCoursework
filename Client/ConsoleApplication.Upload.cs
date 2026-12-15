using CryptoLibrary;
using System.Security.Cryptography;

namespace Client;

public sealed partial class ConsoleApplication
{
    private static async Task UploadAsync(ApiClient api, CancellationToken ct)
    {
        string path = await ConsoleInput.ReadAsync("Путь к исходному файлу (Enter — отмена): ", ct);
        if (path.Length == 0) return;
        path = Path.GetFullPath(path);
        string name = Path.GetFileName(path);
        if (!LocalFiles.IsValidName(name)) { Console.WriteLine("Некорректное имя файла."); return; }
        if (!File.Exists(path)) { Console.WriteLine("Файл не найден."); return; }
        string choice = (await ConsoleInput.ReadAsync("Алгоритм (1 — RC5, 2 — MacGuffin, 0 — отмена): ", ct)).Trim();
        if (choice == "0") return;
        if (choice is not ("1" or "2")) { Console.WriteLine("Неизвестный алгоритм."); return; }
        byte algorithm = choice == "1" ? CipherFactory.Rc5Id : CipherFactory.MacGuffinId;
        byte[]? key = await ReadKeyAsync(ct);
        if (key is null) return;
        try
        {
            byte[] plaintext = await LocalFiles.ReadAsync(path, ct);
            byte[] container;
            try { container = FileEncryptionService.Encrypt(plaintext, algorithm, key); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
            ct.ThrowIfCancellationRequested();
            var file = await api.UploadAsync(name, container, ct);
            Console.WriteLine($"Файл загружен. ID: {file.Id}; размер контейнера: {file.Size} байт.");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task<byte[]?> ReadKeyAsync(CancellationToken ct)
    {
        string text = await ConsoleInput.SecretAsync("Ключ файла (32 hex-символа, Enter — отмена): ", ct);
        if (text.Length == 0) return null;
        if (text.Length != 32 || !text.All(Uri.IsHexDigit))
        { Console.WriteLine("Ключ должен состоять из 32 шестнадцатеричных символов."); return null; }
        return Convert.FromHexString(text);
    }
}
