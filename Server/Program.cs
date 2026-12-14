using System.Net;
using Server.Data;
using Server.Endpoints;
using Server.Services;

var builder = WebApplication.CreateBuilder(args);

// Учебный сервер принимает запросы только на локальном компьютере.
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, 5080);
    options.Limits.MaxRequestBodySize = 16 * 1024 * 1024 + 70;
});

string dataRoot = Path.GetFullPath(Path.Combine(
    builder.Environment.ContentRootPath, "..", "data"));
var database = new StorageDatabase(dataRoot);
database.Initialize();

builder.Services.AddSingleton(database);
builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<FileRepository>();
builder.Services.AddSingleton<FileStorageService>();

var app = builder.Build();

// Не возвращаем клиенту детали внутренних ошибок базы или файловой системы.
app.UseExceptionHandler(errorApp => errorApp.Run(async context =>
{
    await Results.Json(new { error = "Внутренняя ошибка сервера." }, statusCode: 500)
        .ExecuteAsync(context);
}));

// Восстанавливаем хранилище до начала обработки HTTP-запросов.
app.Services.GetRequiredService<FileStorageService>().Recover();
AuthEndpoints.Map(app);
FileEndpoints.Map(app);

app.Logger.LogInformation("База данных: {DatabasePath}", database.DatabasePath);
await app.RunAsync();
