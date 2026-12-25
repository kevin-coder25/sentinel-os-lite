using System.Collections.Concurrent;
using System.Text.Json;
using SentinelOS.Server.Models;
using SentinelOS.Server.Services;

namespace SentinelOS.Server.Middleware;

public sealed class OwaspSecurityMiddleware
{
    public const string SessionItemKey = "SentinelSession";
    private const int MaxApiRequestsPerMinute = 300;

    private readonly RequestDelegate _next;
    private readonly AuthService _auth;
    private readonly ConcurrentDictionary<string, RateBucket> _rateBuckets = new();

    private sealed class RateBucket
    {
        public readonly object LockObj = new();
        public int Count;
        public DateTimeOffset WindowStart = DateTimeOffset.UtcNow;
    }

    public OwaspSecurityMiddleware(RequestDelegate next, AuthService auth)
    {
        _next = next;
        _auth = auth;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        ApplySecurityHeaders(ctx);

        var path = ctx.Request.Path.Value ?? "/";
        var method = ctx.Request.Method;
        bool isApi = path.StartsWith("/api/", StringComparison.Ordinal);

        // Anti DNS-rebinding: a remote site can point its own hostname at 127.0.0.1, so binding to
        // loopback is not enough. Only serve requests addressed to a loopback name.
        if (!IsLoopbackHost(ctx.Request.Host.Host))
        {
            ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
            await WriteJsonErrorAsync(ctx, "Invalid Host header.");
            return;
        }

        if (isApi)
        {
            ctx.Response.Headers["Cache-Control"] = "no-store, max-age=0";
            ctx.Response.Headers["Pragma"] = "no-cache";
        }

        try
        {
            if (isApi && !path.Equals("/api/v1/stream", StringComparison.Ordinal))
            {
                var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "local";
                if (IsRateLimited(clientIp))
                {
                    ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    ctx.Response.Headers["Retry-After"] = "60";
                    await WriteJsonErrorAsync(ctx, "Rate limit exceeded.");
                    return;
                }
            }

            if (path.StartsWith("/api/v1/", StringComparison.Ordinal))
            {
                bool isPublic = path.Equals("/api/v1/health", StringComparison.Ordinal) ||
                                (path.Equals("/api/v1/auth/status", StringComparison.Ordinal) &&
                                 HttpMethods.IsGet(method)) ||
                                (path.Equals("/api/v1/auth/setup", StringComparison.Ordinal) &&
                                 HttpMethods.IsPost(method)) ||
                                (path.Equals("/api/v1/auth/login", StringComparison.Ordinal) &&
                                 HttpMethods.IsPost(method)) ||
                                (path.Equals("/api/v1/auth/google/start", StringComparison.Ordinal) &&
                                 HttpMethods.IsPost(method)) ||
                                (path.Equals("/api/v1/auth/google/poll", StringComparison.Ordinal) &&
                                 HttpMethods.IsGet(method)) ||
                                (path.Equals("/api/v1/auth/google/complete-2fa", StringComparison.Ordinal) &&
                                 HttpMethods.IsPost(method));

                if (!isPublic)
                {
                    ctx.Request.Cookies.TryGetValue(AuthService.SessionCookieName, out var sid);
                    SessionInfo? session = _auth.ValidateSession(sid);
                    if (session == null)
                    {
                        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        await WriteJsonErrorAsync(ctx, "Authentication required.");
                        return;
                    }

                    bool isMutating = HttpMethods.IsPost(method) ||
                                      HttpMethods.IsPut(method) ||
                                      HttpMethods.IsDelete(method) ||
                                      HttpMethods.IsPatch(method);

                    if (isMutating)
                    {
                        var csrfHeader = ctx.Request.Headers["X-CSRF-Token"].FirstOrDefault();
                        if (!AuthService.ValidateCsrf(session, csrfHeader))
                        {
                            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                            await WriteJsonErrorAsync(ctx, "Invalid or missing CSRF token.");
                            return;
                        }
                    }

                    ctx.Items[SessionItemKey] = session;
                }
            }

            await _next(ctx);
        }
        catch (PythonEngineException ex)
        {
            if (!ctx.Response.HasStarted)
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                await WriteJsonErrorAsync(ctx, SanitizeLog(ex.Message));
            }
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            // Client disconnected normally (e.g., SSE close).
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[HTTP] Unhandled error on {SanitizeLog(path)}: {SanitizeLog(ex.GetType().Name)}");
            if (!ctx.Response.HasStarted)
            {
                ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
                await WriteJsonErrorAsync(ctx, "Internal server error.");
            }
        }
    }

    private static bool IsLoopbackHost(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host is "127.0.0.1" or "[::1]";

    private static void ApplySecurityHeaders(HttpContext ctx)
    {
        var headers = ctx.Response.Headers;
        headers["Content-Security-Policy"] =
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
            "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), usb=()";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers["X-Permitted-Cross-Domain-Policies"] = "none";
    }

    private bool IsRateLimited(string ip)
    {
        var now = DateTimeOffset.UtcNow;
        if (_rateBuckets.Count > 1024)
        {
            foreach (var kv in _rateBuckets)
            {
                if (now - kv.Value.WindowStart > TimeSpan.FromMinutes(2))
                {
                    _rateBuckets.TryRemove(kv.Key, out _);
                }
            }
        }

        var bucket = _rateBuckets.GetOrAdd(ip, _ => new RateBucket());
        lock (bucket.LockObj)
        {
            if (now - bucket.WindowStart > TimeSpan.FromMinutes(1))
            {
                bucket.WindowStart = now;
                bucket.Count = 0;
            }
            bucket.Count++;
            return bucket.Count > MaxApiRequestsPerMinute;
        }
    }

    private static Task WriteJsonErrorAsync(HttpContext ctx, string message)
    {
        ctx.Response.ContentType = "application/json; charset=utf-8";
        var json = JsonSerializer.Serialize(new { error = message });
        return ctx.Response.WriteAsync(json);
    }

    private static string SanitizeLog(string raw)
    {
        var chars = raw.Select(c => char.IsControl(c) ? ' ' : c).ToArray();
        var clean = new string(chars);
        return clean.Length > 200 ? clean[..200] : clean;
    }
}
