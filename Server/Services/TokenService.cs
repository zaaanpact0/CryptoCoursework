using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;

namespace Server.Services;

public sealed class TokenService
{
    public const int TokenSize = 32;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(60);

    private sealed record Session(string UserId, DateTimeOffset ExpiresAtUtc);
    private readonly ConcurrentDictionary<string, Session> _sessions = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock;

    public TokenService() : this(TimeProvider.System) { }

    // Позволяет проверить истечение срока в тестах без ожидания часа.
    public TokenService(TimeProvider clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public (string Token, DateTimeOffset ExpiresAtUtc) Issue(string userId)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        DateTimeOffset now = _clock.GetUtcNow();
        foreach (var entry in _sessions)
        {
            if (entry.Value.ExpiresAtUtc <= now)
                _sessions.TryRemove(entry.Key, out _);
        }

        DateTimeOffset expires = now.Add(Lifetime);
        string token;
        do
        {
            token = Convert.ToHexString(RandomNumberGenerator.GetBytes(TokenSize));
        }
        while (!_sessions.TryAdd(token, new Session(userId, expires)));

        return (token, expires);
    }

    public bool TryValidate(string? token, out string userId)
    {
        userId = string.Empty;
        if (token is null || token.Length != TokenSize * 2 ||
            !_sessions.TryGetValue(token, out var session))
            return false;

        if (session.ExpiresAtUtc <= _clock.GetUtcNow())
        {
            _sessions.TryRemove(token, out _);
            return false;
        }

        userId = session.UserId;
        return true;
    }

    // Этот метод будут использовать все четыре файловых маршрута.
    public bool TryGetUserId(HttpRequest request, out string userId)
    {
        userId = string.Empty;
        var values = request.Headers["Authorization"];
        if (values.Count != 1 ||
            !AuthenticationHeaderValue.TryParse(values[0], out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))
            return false;

        return TryValidate(header.Parameter, out userId);
    }
}
