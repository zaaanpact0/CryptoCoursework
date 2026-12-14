using System.Text.Json;
using Server.Data;
using Server.Models;
using Server.Services;

namespace Server.Endpoints;

public static class AuthEndpoints
{
    public sealed record Credentials(string? Login, string? Password);

    public static void Map(WebApplication app)
    {
        app.MapPost("/api/auth/register", RegisterAsync);
        app.MapPost("/api/auth/login", LoginAsync);
    }

    private static async Task<IResult> RegisterAsync(
        HttpRequest request, UserRepository users, CancellationToken cancellationToken)
    {
        if (!request.HasJsonContentType())
            return Error(415, "Ожидается JSON.");

        var credentials = await ReadCredentialsAsync(request, cancellationToken);
        if (!TryNormalize(credentials, out string login, out string password))
            return Error(400, "Логин: 3–32 символа ASCII (буквы, цифры, точка, дефис, подчёркивание). Пароль: 8–128 символов.");

        cancellationToken.ThrowIfCancellationRequested();
        var (salt, hash, iterations) = PasswordHasher.HashPassword(password);
        var user = new User(Guid.NewGuid().ToString("D"), login, salt, hash, iterations);
        cancellationToken.ThrowIfCancellationRequested();

        // UNIQUE в SQLite гарантирует уникальность даже при одновременных запросах.
        if (!users.TryAdd(user))
            return Error(409, "Логин уже занят.");

        return Results.Json(new { id = user.Id, login = user.Login }, statusCode: 201);
    }

    private static async Task<IResult> LoginAsync(
        HttpRequest request, UserRepository users, TokenService tokens,
        CancellationToken cancellationToken)
    {
        if (!request.HasJsonContentType())
            return Error(415, "Ожидается JSON.");

        var credentials = await ReadCredentialsAsync(request, cancellationToken);
        if (!TryNormalize(credentials, out string login, out string password))
            return Error(400, "Некорректный логин или пароль.");

        cancellationToken.ThrowIfCancellationRequested();
        User? user = users.FindByLogin(login);
        if (user is null || !PasswordHasher.VerifyPassword(
                password, user.Salt, user.PasswordHash, user.Iterations))
            return Error(401, "Неверный логин или пароль.");

        cancellationToken.ThrowIfCancellationRequested();
        var (token, expiresAtUtc) = tokens.Issue(user.Id);
        return Results.Ok(new { token, expiresAtUtc });
    }

    private static async Task<Credentials?> ReadCredentialsAsync(
        HttpRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return await request.ReadFromJsonAsync<Credentials>(cancellationToken);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool TryNormalize(Credentials? credentials, out string login, out string password)
    {
        login = string.Empty;
        password = string.Empty;
        if (credentials?.Login is not string rawLogin ||
            credentials.Password is not string rawPassword ||
            rawLogin.Length is < 3 or > 32 ||
            rawPassword.Length < PasswordHasher.MinPasswordLength ||
            rawPassword.Length > PasswordHasher.MaxPasswordLength)
            return false;

        foreach (char ch in rawLogin)
        {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch is '.' or '-' or '_'))
                return false;
        }

        login = rawLogin.ToLowerInvariant();
        password = rawPassword; // Не обрезаем и не нормализуем пароль.
        return true;
    }

    private static IResult Error(int status, string message) =>
        Results.Json(new { error = message }, statusCode: status);
}
