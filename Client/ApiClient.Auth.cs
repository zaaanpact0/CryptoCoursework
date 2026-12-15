using System.Net;
using System.Net.Http.Json;

namespace Client;

public sealed partial class ApiClient
{
    public sealed record Registration(string Id, string Login);
    private sealed record LoginResponse(string Token, DateTimeOffset ExpiresAtUtc);

    public Task<Registration> RegisterAsync(string login, string password, CancellationToken ct) =>
        SendJsonAsync<Registration>(HttpMethod.Post, "api/auth/register", JsonContent.Create(new { login, password }), HttpStatusCode.Created, false, ct);

    public async Task LoginAsync(string login, string password, CancellationToken ct)
    {
        Logout();
        var response = await SendJsonAsync<LoginResponse>(HttpMethod.Post, "api/auth/login",
            JsonContent.Create(new { login, password }), HttpStatusCode.OK, false, ct);
        if (response.Token is null || response.Token.Length != 64 || !response.Token.All(Uri.IsHexDigit) || response.ExpiresAtUtc <= DateTimeOffset.UtcNow)
            throw new InvalidDataException("Некорректный токен сервера.");
        Token = response.Token;
        ExpiresAtUtc = response.ExpiresAtUtc;
    }
}
