using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Client;

public sealed partial class ApiClient : IDisposable
{
    private readonly HttpClient _http = new() { BaseAddress = new Uri("http://127.0.0.1:5080/"), Timeout = TimeSpan.FromSeconds(120) };
    private const int MaxJsonSize = 4 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    public string? Token { get; private set; }
    public DateTimeOffset ExpiresAtUtc { get; private set; }
    public bool IsAuthenticated => Token is not null && ExpiresAtUtc > DateTimeOffset.UtcNow;
    public void Logout() { Token = null; ExpiresAtUtc = default; }
    public void Dispose() => _http.Dispose();

    private async Task<T> SendJsonAsync<T>(HttpMethod method, string path, HttpContent? content,
        HttpStatusCode expected, bool authenticated, CancellationToken ct) where T : class
    {
        byte[] bytes = await SendAsync(method, path, content, expected, authenticated, MaxJsonSize, ct);
        return JsonSerializer.Deserialize<T>(bytes, JsonOptions) ?? throw new InvalidDataException("Пустой ответ сервера.");
    }

    private async Task<byte[]> SendAsync(HttpMethod method, string path, HttpContent? content,
        HttpStatusCode expected, bool authenticated, int limit, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, path) { Content = content };
        if (authenticated)
        {
            if (!IsAuthenticated) { Logout(); throw new ApiException(HttpStatusCode.Unauthorized, "Сеанс завершён. Войдите снова."); }
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(120));
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        if (response.StatusCode != expected)
        {
            if (authenticated && response.StatusCode == HttpStatusCode.Unauthorized) Logout();
            // Не выводим непроверенное содержимое ответа (оно может содержать секреты).
            throw new ApiException(response.StatusCode, response.StatusCode switch
            {
                HttpStatusCode.BadRequest => "Некорректные данные запроса.",
                HttpStatusCode.Unauthorized => authenticated ? "Сеанс завершён. Войдите снова." : "Неверный логин или пароль.",
                HttpStatusCode.NotFound => "Файл не найден.",
                HttpStatusCode.Conflict => "Логин уже занят.",
                HttpStatusCode.RequestEntityTooLarge => "Файл слишком большой.",
                HttpStatusCode.UnsupportedMediaType => "Неподдерживаемый тип данных.",
                _ => $"Сервер вернул HTTP {(int)response.StatusCode}."
            });
        }
        if (expected == HttpStatusCode.NoContent) return Array.Empty<byte>();
        if (response.Content.Headers.ContentLength is long length && length > limit)
            throw new InvalidDataException("Ответ сервера превышает допустимый размер.");
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        using var output = new MemoryStream();
        byte[] buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer.AsMemory(), timeout.Token)) != 0)
        {
            if (output.Length + read > limit) throw new InvalidDataException("Ответ сервера превышает допустимый размер.");
            await output.WriteAsync(buffer.AsMemory(0, read), timeout.Token);
        }
        return output.ToArray();
    }
}

public sealed class ApiException(HttpStatusCode status, string message) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}
