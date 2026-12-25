using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace SentinelOS.Server.Services;

public sealed class PythonEngineClient
{
    private const int MaxFrameBytes = 1_048_576;
    private readonly string _socketPath;
    private long _nextId;

    public PythonEngineClient(string dataDir)
    {
        _socketPath = Path.Combine(dataDir, "sentinel_ipc.sock");
    }

    public async Task<JsonElement> CallAsync(string method, object? parameters = null, CancellationToken ct = default, int timeoutSeconds = 15)
    {
        var reqId = Interlocked.Increment(ref _nextId);
        var payloadObj = new
        {
            id = reqId,
            method,
            @params = parameters ?? new { }
        };
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payloadObj);
        if (payloadBytes.Length > MaxFrameBytes)
        {
            throw new InvalidOperationException("IPC payload exceeds maximum size.");
        }

        using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        await sock.ConnectAsync(new UnixDomainSocketEndPoint(_socketPath), timeoutCts.Token);

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payloadBytes.Length);
        await SendAllAsync(sock, header, timeoutCts.Token);
        await SendAllAsync(sock, payloadBytes, timeoutCts.Token);

        var respHeader = await ReadExactAsync(sock, 4, timeoutCts.Token);
        var respLen = BinaryPrimitives.ReadUInt32BigEndian(respHeader);
        if (respLen == 0 || respLen > MaxFrameBytes)
        {
            throw new InvalidOperationException($"Invalid IPC response frame length: {respLen}");
        }

        var respBytes = await ReadExactAsync(sock, (int)respLen, timeoutCts.Token);
        using var doc = JsonDocument.Parse(respBytes);
        var root = doc.RootElement.Clone();

        if (!root.TryGetProperty("ok", out var okProp) || !okProp.GetBoolean())
        {
            var err = root.TryGetProperty("error", out var errProp) ? errProp.GetString() : "IPC request failed";
            throw new PythonEngineException(err ?? "IPC request failed");
        }

        return root.TryGetProperty("result", out var resultProp) ? resultProp : default;
    }

    private static async Task SendAllAsync(Socket sock, byte[] data, CancellationToken ct)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int sent = await sock.SendAsync(data.AsMemory(offset), SocketFlags.None, ct);
            if (sent <= 0)
            {
                throw new IOException("Unix socket closed while sending");
            }
            offset += sent;
        }
    }

    private static async Task<byte[]> ReadExactAsync(Socket sock, int length, CancellationToken ct)
    {
        var buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await sock.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, ct);
            if (read <= 0)
            {
                throw new IOException("Unix socket closed while receiving");
            }
            offset += read;
        }
        return buffer;
    }
}

public sealed class PythonEngineException : Exception
{
    public PythonEngineException(string message) : base(message) { }
}
