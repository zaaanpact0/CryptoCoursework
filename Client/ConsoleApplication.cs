namespace Client;

public sealed partial class ConsoleApplication
{
    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                Console.WriteLine("\nCryptoCoursework\n1. Регистрация\n2. Вход\n0. Завершение работы");
                Console.Write("Выбор: ");
                string? choice = await Console.In.ReadLineAsync(ct);
                if (choice is null or "0") return;
                switch (choice.Trim())
                {
                    case "1": case "2": Console.WriteLine("Команда пока не реализована."); break;
                    default: Console.WriteLine("Неизвестный пункт меню."); break;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
}
