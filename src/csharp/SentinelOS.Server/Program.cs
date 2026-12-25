using System.Net;
using System.Text;
using System.Text.Json;
using SentinelOS.Server.Middleware;
using SentinelOS.Server.Models;
using SentinelOS.Server.Native;
using SentinelOS.Server.Services;

static int ResolvePort(string[] args)
{
    for (int i = 0; i < args.Length - 1; i++)
    {
        if (args[i] == "--port" && int.TryParse(args[i + 1], out int parsed) && parsed > 0 && parsed <= 65535)
        {
            return parsed;
        }
    }
    var envPort = Environment.GetEnvironmentVariable("SENTINEL_PORT");
    if (int.TryParse(envPort, out int p) && p > 0 && p <= 65535)
    {
        return p;
    }
    return 8080;
}

static string ResolveDataDir(string[] args)
{
    for (int i = 0; i < args.Length - 1; i++)
    {
        if (args[i] == "--data-dir" && !string.IsNullOrWhiteSpace(args[i + 1]))
        {
            return Path.GetFullPath(args[i + 1]);
        }
    }
    var envDir = Environment.GetEnvironmentVariable("SENTINEL_DATA_DIR");
    if (!string.IsNullOrWhiteSpace(envDir))
    {
        return Path.GetFullPath(envDir);
    }
    var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    return Path.Combine(home, ".local", "share", "sentinel-os-lite");
}

int port = ResolvePort(args);
string dataDir = ResolveDataDir(args);
Directory.CreateDirectory(dataDir);
bool webMode = args.Contains("--web-mode", StringComparer.OrdinalIgnoreCase);

if (!webMode)
{
    // Portless standalone native desktop backend mode (0 TCP ports opened)
    var hostBuilder = Host.CreateApplicationBuilder(args);
    hostBuilder.Logging.SetMinimumLevel(LogLevel.Warning);

    hostBuilder.Services.AddSingleton(new AuthService(dataDir, allowInteractiveBootstrap: true));
    hostBuilder.Services.AddSingleton<SentinelCoreNative>();
    hostBuilder.Services.AddSingleton(new PythonEngineClient(dataDir));
    hostBuilder.Services.AddSingleton<GoogleOAuthService>();
    hostBuilder.Services.AddSingleton<TelemetryCollectorService>();
    hostBuilder.Services.AddHostedService(sp => sp.GetRequiredService<TelemetryCollectorService>());
    hostBuilder.Services.AddHostedService(sp => new DesktopIpcServer(
        dataDir,
        sp.GetRequiredService<AuthService>(),
        sp.GetRequiredService<GoogleOAuthService>(),
        sp.GetRequiredService<SentinelCoreNative>(),
        sp.GetRequiredService<PythonEngineClient>(),
        sp.GetRequiredService<TelemetryCollectorService>()));

    var host = hostBuilder.Build();
    host.Run();
    return;
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
    WebRootPath = ResolveWebRoot()
});

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 1_048_576; // 1 MiB
    options.Listen(IPAddress.Loopback, port); // Strictly 127.0.0.1
});

builder.Logging.SetMinimumLevel(LogLevel.Warning);

builder.Services.AddSingleton(new AuthService(dataDir, allowInteractiveBootstrap: true));
builder.Services.AddSingleton<SentinelCoreNative>();
builder.Services.AddSingleton(new PythonEngineClient(dataDir));
builder.Services.AddSingleton<GoogleOAuthService>();
builder.Services.AddSingleton<TelemetryCollectorService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<TelemetryCollectorService>());

var app = builder.Build();

app.UseMiddleware<OwaspSecurityMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

// Health Check (public)
app.MapGet("/api/v1/health", () =>
    Results.Ok(new { status = "ok", service = "SentinelOS.Server", timestamp = DateTimeOffset.UtcNow }));

// Authentication Endpoints
app.MapGet("/api/v1/auth/status", (AuthService auth) => Results.Ok(auth.GetAuthStatus()));

app.MapPost("/api/v1/auth/setup", async (HttpContext ctx, LoginRequest req, AuthService auth, PythonEngineClient py) =>
{
    var res = auth.SetupInitialPassword(req.Username, req.Password);
    if (!res.Success || res.SessionId == null)
    {
        return Results.BadRequest(new { error = res.Error ?? "Initial setup failed." });
    }

    ctx.Response.Cookies.Append(AuthService.SessionCookieName, res.SessionId, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = ctx.Request.IsHttps,
        Path = "/",
        IsEssential = true
    });

    var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
    try { await py.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_SETUP", resource = clientIp, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { username = res.Username, csrf_token = res.CsrfToken });
});

app.MapPost("/api/v1/auth/login", async (HttpContext ctx, LoginRequest req, AuthService auth, PythonEngineClient py) =>
{
    if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrEmpty(req.Password))
    {
        return Results.BadRequest(new { error = "Username and password are required." });
    }

    var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
    var res = auth.Login(req.Username, req.Password, clientIp, req.TotpCode);

    if (res.LockedOut)
    {
        ctx.Response.Headers["Retry-After"] = res.RetryAfterSeconds.ToString();
        try { await py.CallAsync("audit_append", new { actor = req.Username, action = "AUTH_LOGIN", resource = clientIp, outcome = "LOCKED_OUT" }); } catch { }
        return Results.Json(new { error = res.Error }, statusCode: StatusCodes.Status429TooManyRequests);
    }

    if (res.RequiresTwoFactor)
    {
        return Results.Json(new { requires_2fa = true, error = res.Error }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!res.Success || res.SessionId == null)
    {
        try { await py.CallAsync("audit_append", new { actor = req.Username, action = "AUTH_LOGIN", resource = clientIp, outcome = "FAILURE" }); } catch { }
        return Results.Json(new { error = res.Error ?? "Invalid credentials." }, statusCode: StatusCodes.Status401Unauthorized);
    }

    ctx.Response.Cookies.Append(AuthService.SessionCookieName, res.SessionId, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = ctx.Request.IsHttps,
        Path = "/",
        IsEssential = true
    });

    try { await py.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_LOGIN", resource = clientIp, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { username = res.Username, csrf_token = res.CsrfToken });
});

app.MapPost("/api/v1/auth/2fa/enroll/begin", (HttpContext ctx, AuthService auth) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (session == null) return Results.Unauthorized();
    return Results.Ok(auth.BeginTotpEnrollment(session.Username));
});

app.MapPost("/api/v1/auth/2fa/enroll/confirm", async (HttpContext ctx, TotpCodeRequest req, AuthService auth, PythonEngineClient py) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (session == null) return Results.Unauthorized();
    if (!auth.ConfirmTotpEnrollment(session.Username, req.Code, out var recovery, out var error))
    {
        return Results.BadRequest(new { error });
    }
    try { await py.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_2FA_ENABLE", resource = session.Username, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { enabled = true, recovery_codes = recovery });
});

app.MapPost("/api/v1/auth/2fa/disable", async (HttpContext ctx, TotpDisableRequest req, AuthService auth, PythonEngineClient py) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (session == null) return Results.Unauthorized();
    if (!auth.DisableTotp(session.Username, req.CurrentPassword, req.Code, out var error))
    {
        return Results.BadRequest(new { error });
    }
    try { await py.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_2FA_DISABLE", resource = session.Username, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { enabled = false });
});

app.MapGet("/api/v1/auth/google/config", (AuthService auth) =>
{
    var cfg = auth.GetGoogleConfig();
    return Results.Ok(new
    {
        configured = cfg.Configured,
        client_id = cfg.ClientId,
        has_client_secret = !string.IsNullOrEmpty(cfg.ClientSecret),
        allowed_email = cfg.AllowedEmail,
        require_2fa = cfg.Require2fa
    });
});

app.MapPost("/api/v1/auth/google/config", async (HttpContext ctx, GoogleConfigRequest req, AuthService auth, PythonEngineClient py) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (!auth.SaveGoogleConfig(req.ClientId, req.ClientSecret, req.AllowedEmail, req.Require2faOnGoogle, out var error))
    {
        return Results.BadRequest(new { error });
    }
    try { await py.CallAsync("audit_append", new { actor = session?.Username ?? "api", action = "AUTH_GOOGLE_CONFIG", resource = req.AllowedEmail, outcome = "SAVED" }); } catch { }
    return Results.Ok(new { configured = true, allowed_email = req.AllowedEmail, require_2fa = req.Require2faOnGoogle });
});

app.MapDelete("/api/v1/auth/google/config", async (HttpContext ctx, AuthService auth, PythonEngineClient py) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    auth.DisableGoogleConfig();
    try { await py.CallAsync("audit_append", new { actor = session?.Username ?? "api", action = "AUTH_GOOGLE_CONFIG", resource = "google", outcome = "DISABLED" }); } catch { }
    return Results.Ok(new { configured = false });
});

app.MapPost("/api/v1/auth/google/start", (GoogleOAuthService google) => Results.Ok(google.StartFlow()));

app.MapGet("/api/v1/auth/google/poll", (HttpContext ctx, string flow_id, GoogleOAuthService google) =>
{
    var resObj = google.PollFlow(flow_id);
    var json = JsonSerializer.SerializeToElement(resObj);
    if (json.TryGetProperty("status", out var st) && st.GetString() == "authenticated" &&
        json.TryGetProperty("session_id", out var sidProp))
    {
        ctx.Response.Cookies.Append(AuthService.SessionCookieName, sidProp.GetString()!, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = ctx.Request.IsHttps,
            Path = "/",
            IsEssential = true
        });
        return Results.Ok(new
        {
            status = "authenticated",
            username = json.GetProperty("username").GetString(),
            csrf_token = json.GetProperty("csrf_token").GetString(),
            email = json.TryGetProperty("email", out var em) ? em.GetString() : null
        });
    }
    return Results.Ok(json);
});

app.MapPost("/api/v1/auth/google/complete-2fa", async (HttpContext ctx, GoogleComplete2faRequest req, AuthService auth, PythonEngineClient py) =>
{
    var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
    var res = auth.CompleteGoogleTwoFactor(req.Ticket, req.Code, clientIp);
    if (res.LockedOut)
    {
        ctx.Response.Headers["Retry-After"] = res.RetryAfterSeconds.ToString();
        return Results.Json(new { error = res.Error }, statusCode: StatusCodes.Status429TooManyRequests);
    }
    if (!res.Success || res.SessionId == null)
    {
        return Results.Json(new { error = res.Error ?? "2FA verification failed." }, statusCode: StatusCodes.Status401Unauthorized);
    }
    ctx.Response.Cookies.Append(AuthService.SessionCookieName, res.SessionId, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = ctx.Request.IsHttps,
        Path = "/",
        IsEssential = true
    });
    try { await py.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_GOOGLE_2FA", resource = clientIp, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { username = res.Username, csrf_token = res.CsrfToken });
});

app.MapPost("/api/v1/auth/logout", async (HttpContext ctx, AuthService auth, PythonEngineClient py) =>
{
    ctx.Request.Cookies.TryGetValue(AuthService.SessionCookieName, out var sid);
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    auth.Logout(sid);
    ctx.Response.Cookies.Delete(AuthService.SessionCookieName, new CookieOptions { Path = "/" });
    try { await py.CallAsync("audit_append", new { actor = session?.Username ?? "unknown", action = "AUTH_LOGOUT", resource = "session", outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { status = "logged_out" });
});

app.MapGet("/api/v1/auth/me", (HttpContext ctx) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (session == null) return Results.Unauthorized();
    return Results.Ok(new { username = session.Username, csrf_token = session.CsrfToken });
});

app.MapPost("/api/v1/auth/change-password", async (HttpContext ctx, ChangePasswordRequest req, AuthService auth, PythonEngineClient py) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    if (session == null) return Results.Unauthorized();
    if (!auth.ChangePassword(session.Username, req.CurrentPassword, req.NewPassword, out var error))
    {
        return Results.BadRequest(new { error });
    }
    try { await py.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_CHANGE_PASSWORD", resource = session.Username, outcome = "SUCCESS" }); } catch { }
    return Results.Ok(new { status = "password_updated" });
});

// Live Process & Zombie Endpoints
app.MapGet("/api/v1/processes", (TelemetryCollectorService collector) =>
    Results.Content(collector.GetLatestSnapshotJson(), "application/json; charset=utf-8"));

app.MapGet("/api/v1/zombies", (SentinelCoreNative native) =>
    Results.Content(native.DetectZombiesJson(), "application/json; charset=utf-8"));

app.MapGet("/api/v1/metrics/summary", (TelemetryCollectorService collector) =>
    Results.Ok(collector.GetStatusSummary()));

app.MapGet("/api/v1/syscall-demo", (SentinelCoreNative native) =>
    Results.Content(native.RunSyscallDemoJson(), "application/json; charset=utf-8"));

app.MapGet("/api/v1/device/specs", (SentinelCoreNative native) =>
    Results.Content(native.GetDeviceSpecsJson(), "application/json; charset=utf-8"));

// Real-Time Server-Sent Events Stream
app.MapGet("/api/v1/stream", async (HttpContext ctx, TelemetryCollectorService collector) =>
{
    ctx.Response.Headers["Content-Type"] = "text/event-stream; charset=utf-8";
    ctx.Response.Headers["Cache-Control"] = "no-store, no-cache";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";

    var (subId, reader) = collector.Subscribe();
    try
    {
        // Push immediate initial snapshot event so UI renders without waiting 1s
        var initial = JsonSerializer.Serialize(new
        {
            type = "init",
            snapshot = JsonDocument.Parse(collector.GetLatestSnapshotJson()).RootElement,
            history = collector.GetHistory()
        });
        await ctx.Response.WriteAsync($"data: {initial}\n\n", ctx.RequestAborted);
        await ctx.Response.Body.FlushAsync(ctx.RequestAborted);

        await foreach (var payload in reader.ReadAllAsync(ctx.RequestAborted))
        {
            await ctx.Response.WriteAsync($"data: {payload}\n\n", ctx.RequestAborted);
            await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
        }
    }
    catch (OperationCanceledException)
    {
        // Expected on client disconnect
    }
    finally
    {
        collector.Unsubscribe(subId);
    }
});

// FIM Endpoints
app.MapGet("/api/v1/fim/baselines", async (PythonEngineClient py, CancellationToken ct) =>
{
    var res = await py.CallAsync("fim_list", new { }, ct);
    return Results.Ok(res);
});

app.MapPost("/api/v1/fim/watch", async (HttpContext ctx, FimWatchRequest req, PythonEngineClient py, TelemetryCollectorService collector, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var res = await py.CallAsync("fim_add", new { path = req.Path, actor = session?.Username ?? "api" }, ct);
    if (res.TryGetProperty("baseline", out var b) && b.TryGetProperty("path", out var p))
    {
        var canon = p.GetString();
        if (!string.IsNullOrEmpty(canon)) collector.SyncWatchAdded(canon);
    }
    return Results.Ok(res);
});

app.MapPost("/api/v1/fim/rebaseline", async (HttpContext ctx, FimWatchRequest req, PythonEngineClient py, TelemetryCollectorService collector, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var res = await py.CallAsync("fim_rebaseline", new { path = req.Path, actor = session?.Username ?? "api" }, ct);
    if (res.TryGetProperty("baseline", out var b) && b.TryGetProperty("path", out var p))
    {
        var canon = p.GetString();
        if (!string.IsNullOrEmpty(canon)) collector.SyncWatchAdded(canon);
    }
    return Results.Ok(res);
});

app.MapDelete("/api/v1/fim/watch", async (HttpContext ctx, string path, PythonEngineClient py, TelemetryCollectorService collector, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var res = await py.CallAsync("fim_remove", new { path, actor = session?.Username ?? "api" }, ct);
    collector.SyncWatchRemoved(Path.GetFullPath(path));
    return Results.Ok(res);
});

app.MapPost("/api/v1/fim/scan", async (PythonEngineClient py, CancellationToken ct) =>
{
    var res = await py.CallAsync("fim_scan", new { bypass_cooldown = true }, ct);
    return Results.Ok(res);
});

// Alerts Endpoints
app.MapGet("/api/v1/alerts", async (string? severity, string? status, string? search, int? limit, PythonEngineClient py, CancellationToken ct) =>
{
    var res = await py.CallAsync("alerts_list", new
    {
        severity,
        status,
        search,
        limit = limit ?? 200
    }, ct);
    return Results.Ok(res);
});

app.MapPost("/api/v1/alerts/{id:int}/status", async (HttpContext ctx, int id, AlertStatusRequest req, PythonEngineClient py, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var res = await py.CallAsync("alert_update_status", new
    {
        id,
        status = req.Status,
        actor = session?.Username ?? "api"
    }, ct);
    return Results.Ok(res);
});

// Audit Log & Integrity Verification
app.MapGet("/api/v1/audit", async (int? limit, PythonEngineClient py, CancellationToken ct) =>
{
    var res = await py.CallAsync("audit_list", new { limit = limit ?? 100 }, ct);
    return Results.Ok(res);
});

app.MapGet("/api/v1/audit/verify", async (PythonEngineClient py, CancellationToken ct) =>
{
    var res = await py.CallAsync("audit_verify", new { }, ct);
    return Results.Ok(res);
});

// Forensic Export
app.MapGet("/api/v1/reports/export", async (HttpContext ctx, string? format, PythonEngineClient py, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var fmt = string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase) ? "csv" : "json";
    var res = await py.CallAsync("export_report", new { format = fmt, actor = session?.Username ?? "api" }, ct);

    var content = res.GetProperty("content").GetString() ?? "";
    var filename = res.GetProperty("filename").GetString() ?? $"sentinel_alerts.{fmt}";
    var sha256 = res.GetProperty("sha256").GetString() ?? "";

    ctx.Response.Headers["X-Content-SHA256"] = sha256;
    ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"{filename}\"";
    var mime = fmt == "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8";
    return Results.Text(content, mime, Encoding.UTF8);
});

// Controlled OS Lab Scenarios
app.MapPost("/api/v1/lab/run", async (HttpContext ctx, LabRunRequest req, PythonEngineClient py, CancellationToken ct) =>
{
    var session = ctx.Items[OwaspSecurityMiddleware.SessionItemKey] as SessionInfo;
    var res = await py.CallAsync("lab_run", new
    {
        scenario = string.IsNullOrWhiteSpace(req.Scenario) ? "all" : req.Scenario,
        actor = session?.Username ?? "api"
    }, ct);
    return Results.Ok(res);
});

Console.Error.WriteLine($"[SentinelOS.Server] Listening on http://127.0.0.1:{port} (DataDir: {dataDir})");
app.Run();

static string ResolveWebRoot()
{
    var candidates = new[]
    {
        Path.Combine(AppContext.BaseDirectory, "wwwroot"),
        Path.Combine(Directory.GetCurrentDirectory(), "wwwroot"),
        Path.Combine(Directory.GetCurrentDirectory(), "src", "csharp", "SentinelOS.Server", "wwwroot")
    };
    foreach (var c in candidates)
    {
        if (Directory.Exists(c)) return c;
    }
    return Path.Combine(AppContext.BaseDirectory, "wwwroot");
}
