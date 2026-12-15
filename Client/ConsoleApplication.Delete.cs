namespace Client;

public sealed partial class ConsoleApplication
{
    private static async Task DeleteAsync(ApiClient api, CancellationToken ct)
    {
        var file = await SelectFileAsync(api, ct);
        if (file is null) return;
        if ((await ConsoleInput.ReadAsync($"Удалить {file.Name}? (y/N): ", ct)).Trim().ToLowerInvariant() != "y")
        { Console.WriteLine("Удаление отменено."); return; }
        await api.DeleteAsync(file.Id, ct);
        Console.WriteLine("Файл удалён.");
    }
}
