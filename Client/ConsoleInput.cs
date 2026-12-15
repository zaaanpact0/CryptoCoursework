using System.Text;

namespace Client;

internal static class ConsoleInput
{
    public static Task<string> ReadAsync(string prompt, CancellationToken ct) => ReadCoreAsync(prompt, false, ct);
    public static Task<string> SecretAsync(string prompt, CancellationToken ct) => ReadCoreAsync(prompt, true, ct);

    private static async Task<string> ReadCoreAsync(string prompt, bool secret, CancellationToken ct)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected)
            return await Console.In.ReadLineAsync(ct) ?? throw new EndOfStreamException();
        var text = new StringBuilder();
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            if (!Console.KeyAvailable) { await Task.Delay(30, ct); continue; }
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return text.ToString(); }
            if (key.Key == ConsoleKey.D && key.Modifiers.HasFlag(ConsoleModifiers.Control) && text.Length == 0)
                throw new EndOfStreamException();
            if (key.Key == ConsoleKey.Backspace)
            {
                if (text.Length > 0) { text.Length--; if (!secret) Console.Write("\b \b"); }
            }
            else if (!char.IsControl(key.KeyChar)) { text.Append(key.KeyChar); if (!secret) Console.Write(key.KeyChar); }
        }
    }

    public static bool ValidCredentials(string login, string password) =>
        login.Length is >= 3 and <= 32 && login.All(ch =>
            ch is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '-' or '_') &&
        password.Length is >= 8 and <= 128;
}
