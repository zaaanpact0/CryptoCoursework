using System.Net;

var builder = WebApplication.CreateBuilder(args);

// Сервер доступен только на локальном компьютере.
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, 5080);

    // 16 МиБ исходных данных + заголовок, дополнение и тег HMAC.
    options.Limits.MaxRequestBodySize = 16 * 1024 * 1024 + 70;
});

var app = builder.Build();

// Маршруты регистрации, входа и работы с файлами добавим отдельно.
await app.RunAsync();
