using System.Net;
using System.Net.Http.Headers;
using CryptoLibrary;

namespace Client;

public sealed partial class ApiClient
{
    public sealed record RemoteFile(string Id, string Name, string Path, long Size);

    public Task<RemoteFile> UploadAsync(string name, byte[] container, CancellationToken ct)
    {
        var content = new ByteArrayContent(container);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return SendJsonAsync<RemoteFile>(HttpMethod.Post, "api/files?name=" + Uri.EscapeDataString(name),
            content, HttpStatusCode.Created, true, ct);
    }
    public Task<RemoteFile[]> ListAsync(CancellationToken ct) =>
        SendJsonAsync<RemoteFile[]>(HttpMethod.Get, "api/files", null, HttpStatusCode.OK, true, ct);

    public Task<byte[]> DownloadAsync(string id, CancellationToken ct) =>
        SendAsync(HttpMethod.Get, "api/files/" + Uri.EscapeDataString(id), null,
            HttpStatusCode.OK, true, EncryptedFileFormat.MaxContainerSize, ct);
    public async Task DeleteAsync(string id, CancellationToken ct) =>
        _ = await SendAsync(HttpMethod.Delete, "api/files/" + Uri.EscapeDataString(id), null,
            HttpStatusCode.NoContent, true, 0, ct);
}
