using System.Net.Http.Headers;
using Server.Services;

namespace Server.Endpoints;

public static class FileEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/api/files", ListAsync);
        app.MapPost("/api/files", UploadAsync);
        app.MapGet("/api/files/{id}", DownloadAsync);
        app.MapDelete("/api/files/{id}", DeleteAsync);
    }

    private static async Task<IResult> ListAsync(HttpRequest request, TokenService tokens,
        FileStorageService storage, CancellationToken ct)
    {
        if (!tokens.TryGetUserId(request, out string owner)) return Unauthorized();
        return Results.Ok(await storage.ListAsync(owner, ct));
    }

    private static async Task<IResult> UploadAsync(HttpRequest request, TokenService tokens,
        FileStorageService storage, CancellationToken ct)
    {
        if (!tokens.TryGetUserId(request, out string owner)) return Unauthorized();
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var type) ||
            !string.Equals(type.MediaType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
            return Error(415, "Ожидается application/octet-stream.");
        var names = request.Query["name"];
        if (names.Count != 1 || !FileStorageService.IsValidName(names[0]))
            return Error(400, "Некорректное имя файла.");
        try
        {
            var file = await storage.UploadAsync(owner, names[0]!, request.Body, request.ContentLength, ct);
            return Results.Json(file.ToResponse(), statusCode: 201);
        }
        catch (StorageInputException ex) { return Error(ex.StatusCode, ex.Message); }
        catch (BadHttpRequestException ex) when (ex.StatusCode == 413 || ex.StatusCode == 400)
        {
            return Error(ex.StatusCode, ex.StatusCode == 413 ? "Файл слишком большой." : "Некорректное тело запроса.");
        }
    }

    private static async Task<IResult> DownloadAsync(string id, HttpRequest request, TokenService tokens,
        FileStorageService storage, CancellationToken ct)
    {
        if (!tokens.TryGetUserId(request, out string owner)) return Unauthorized();
        if (!Guid.TryParseExact(id, "N", out var guid)) return Error(400, "Некорректный ID файла.");
        byte[]? data = await storage.DownloadAsync(owner, guid.ToString("N"), ct);
        if (data is null) return Error(404, "Файл не найден.");
        return Results.File(data, "application/octet-stream");
    }

    private static async Task<IResult> DeleteAsync(string id, HttpRequest request, TokenService tokens,
        FileStorageService storage, CancellationToken ct)
    {
        if (!tokens.TryGetUserId(request, out string owner)) return Unauthorized();
        if (!Guid.TryParseExact(id, "N", out var guid)) return Error(400, "Некорректный ID файла.");
        if (!await storage.DeleteAsync(owner, guid.ToString("N"), ct))
            return Error(404, "Файл не найден.");
        return Results.NoContent();
    }

    private static IResult Unauthorized() => Error(401, "Требуется действительный токен.");
    private static IResult Error(int status, string message) =>
        Results.Json(new { error = message }, statusCode: status);
}
