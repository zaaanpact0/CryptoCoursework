
using System.Net;
using Server.Data;

var builder = WebApplication.CreateBuilder(args);

// Сервер доступен только на локальном компьютере.
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, 5080);

    // Максимальный размер зашифрованного контейнера.
    options.Limits.MaxRequestBodySize = 16 * 1024 * 1024 + 70;
});

// Каталог для хранения данных.
string dataRoot = Path.GetFullPath(Path.Combine(
    builder.Environment.ContentRootPath, "..", "data"));

var database = new StorageDatabase(dataRoot);
database.Initialize();

builder.Services.AddSingleton(database);
builder.Services.AddSingleton<UserRepository>();

var app = builder.Build();

app.Logger.LogInformation(
    "База данных: {DatabasePath}", database.DatabasePath);

await app.RunAsync();
