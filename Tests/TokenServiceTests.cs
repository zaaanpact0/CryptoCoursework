using Microsoft.AspNetCore.Http;
using Server.Services;

public static class TokenServiceTests
{
    public static void Run()
    {
        var clock = new TestClock(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var tokens = new TokenService(clock);
        var first = tokens.Issue("user-1");
        var second = tokens.Issue("user-2");

        Check(first.Token.Length == 64 && Convert.FromHexString(first.Token).Length == 32, "Размер токена");
        Check(first.Token != second.Token, "Разные токены");
        Check(first.ExpiresAtUtc == clock.GetUtcNow().AddHours(1), "Срок действия");
        Check(tokens.TryValidate(first.Token, out string owner) && owner == "user-1", "Первый владелец");
        Check(tokens.TryValidate(second.Token, out owner) && owner == "user-2", "Второй владелец");
        Check(!tokens.TryValidate(null, out _), "Отсутствующий токен");
        Check(!tokens.TryValidate(new string('0', 64), out _), "Неизвестный токен");

        var request = new DefaultHttpContext().Request;
        Check(!tokens.TryGetUserId(request, out _), "Отсутствующий заголовок");
        request.Headers["Authorization"] = "Basic " + first.Token;
        Check(!tokens.TryGetUserId(request, out _), "Неверная схема");
        request.Headers["Authorization"] = "Bearer " + first.Token;
        Check(tokens.TryGetUserId(request, out owner) && owner == "user-1", "Bearer-заголовок");
        request.Headers["Authorization"] = new Microsoft.Extensions.Primitives.StringValues(
            new[] { "Bearer " + first.Token, "Bearer " + second.Token });
        Check(!tokens.TryGetUserId(request, out _), "Неоднозначный заголовок");

        clock.Now = first.ExpiresAtUtc.AddSeconds(-1);
        Check(tokens.TryValidate(first.Token, out _), "До истечения срока");
        clock.Now = first.ExpiresAtUtc;
        Check(!tokens.TryValidate(first.Token, out _), "Истечение срока");
        Check(!tokens.TryValidate(second.Token, out _), "Истечение второго токена");
        var next = tokens.Issue("user-1");
        Check(tokens.TryValidate(next.Token, out _), "Повторная авторизация");
        Check(!new TokenService(clock).TryValidate(next.Token, out _), "Перезапуск сервера");
        Console.WriteLine("Все тесты TokenService пройдены.");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition) throw new InvalidOperationException("TokenService: " + name);
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
