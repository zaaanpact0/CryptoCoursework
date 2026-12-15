using System.Text.Json;
using System.Security.Cryptography;

namespace Client;

public sealed partial class ConsoleApplication
{
    public async Task RunAsync(CancellationToken ct)
    {
        using var api = new ApiClient();
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!api.IsAuthenticated)
                {
                    api.Logout();
                    Console.WriteLine("\nCryptoCoursework\n1. Регистрация\n2. Вход\n0. Завершение работы");
                    string choice = (await ConsoleInput.ReadAsync("Выбор: ", ct)).Trim();
                    if (choice == "0") return;
                    if (choice is "1" or "2") await AuthenticateAsync(api, choice == "1", ct);
                    else Console.WriteLine("Неизвестный пункт меню.");
                }
                else
                {
                    Console.WriteLine("\n1. Загрузить файл\n2. Скачать файл\n3. Список файлов\n4. Удалить файл\n5. Выход из аккаунта\n0. Завершение работы");
                    string choice = (await ConsoleInput.ReadAsync("Выбор: ", ct)).Trim();
                    if (choice == "0") return;
                    if (choice == "1") await UploadAsync(api, ct);
                    else if (choice == "2") await DownloadAsync(api, ct);
                    else if (choice == "3") ShowFiles(await api.ListAsync(ct));
                    else if (choice == "4") await DeleteAsync(api, ct);
                    else if (choice == "5") api.Logout();
                    else Console.WriteLine("Неизвестный пункт меню.");
                }
            }
            catch (EndOfStreamException) { return; }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (OperationCanceledException) { Console.WriteLine("Превышено время ожидания ответа."); }
            catch (ApiException ex) { Console.WriteLine(ex.Message); }
            catch (InvalidDataException ex) { Console.WriteLine(ex.Message); }
            catch (HttpRequestException) { Console.WriteLine("Не удалось связаться с сервером."); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException or JsonException or NotSupportedException)
            { Console.WriteLine("Операция не выполнена: проверьте данные, путь, ключ и доступ к файлу."); }
        }
    }

    private static async Task AuthenticateAsync(ApiClient api, bool register, CancellationToken ct)
    {
        string login = await ConsoleInput.ReadAsync("Логин: ", ct);
        string password = await ConsoleInput.SecretAsync("Пароль: ", ct);
        if (!ConsoleInput.ValidCredentials(login, password))
        { Console.WriteLine("Логин: 3–32 символа ASCII (буквы, цифры, ._-); пароль: 8–128 символов."); return; }
        if (register)
        {
            if (password != await ConsoleInput.SecretAsync("Повторите пароль: ", ct))
            { Console.WriteLine("Пароли не совпадают."); return; }
            await api.RegisterAsync(login, password, ct);
            Console.WriteLine("Пользователь зарегистрирован. Теперь можно войти.");
        }
        else
        {
            await api.LoginAsync(login, password, ct);
            Console.WriteLine("Вход выполнен.");
        }
    }
}
