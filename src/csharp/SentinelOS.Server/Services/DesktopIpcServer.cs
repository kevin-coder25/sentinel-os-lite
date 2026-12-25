using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using SentinelOS.Server.Models;
using SentinelOS.Server.Native;

namespace SentinelOS.Server.Services;

/// <summary>
/// Portless 0600 Unix Domain Socket JSON-RPC server for the native PyQt6 desktop UI.
/// Enforces SO_PEERCRED UID matching, PBKDF2-SHA256 session auth, and CSRF token checks.
/// </summary>
public sealed class DesktopIpcServer : BackgroundService
{
    private const int MaxFrameBytes = 2_097_152; // 2 MiB for large process snapshots
    private const int SolSocket = 1;
    private const int SoPeerCred = 17;

    [DllImport("libc")]
    private static extern uint geteuid();

    private readonly string _socketPath;
    private readonly AuthService _auth;
    private readonly GoogleOAuthService _google;
    private readonly SentinelCoreNative _native;
    private readonly PythonEngineClient _python;
    private readonly TelemetryCollectorService _collector;
    private readonly uint _expectedUid;
    private readonly SemaphoreSlim _clientSlots = new(32, 32);

    public DesktopIpcServer(
        string dataDir,
        AuthService auth,
        GoogleOAuthService google,
        SentinelCoreNative native,
        PythonEngineClient python,
        TelemetryCollectorService collector)
    {
        _socketPath = Path.Combine(dataDir, "sentinel_desktop.sock");
        _auth = auth;
        _google = google;
        _native = native;
        _python = python;
        _collector = collector;
        _expectedUid = OperatingSystem.IsLinux() ? geteuid() : 0;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (File.Exists(_socketPath))
        {
            File.Delete(_socketPath);
        }

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(_socketPath));
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(_socketPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        listener.Listen(16);

        Console.Error.WriteLine($"[SentinelOS.DesktopEngine] Listening on {_socketPath} (mode 0600, uid={_expectedUid}, 0 open TCP ports)");

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await listener.AcceptAsync(stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                if (!_clientSlots.Wait(0))
                {
                    client.Dispose();
                    continue;
                }
                _ = Task.Run(() => HandleClientAsync(client, stoppingToken), stoppingToken);
            }
        }
        finally
        {
            if (File.Exists(_socketPath))
            {
                try { File.Delete(_socketPath); } catch { }
            }
        }
    }

    private bool VerifyPeerUid(Socket client)
    {
        if (!OperatingSystem.IsLinux())
        {
            return true;
        }
        try
        {
            var credBuf = new byte[12]; // struct ucred { pid_t pid; uid_t uid; gid_t gid; }
            int len = client.GetRawSocketOption(SolSocket, SoPeerCred, credBuf);
            if (len < 12)
            {
                return false;
            }
            uint peerUid = BitConverter.ToUInt32(credBuf, 4);
            return peerUid == _expectedUid;
        }
        catch
        {
            return false;
        }
    }

    private async Task HandleClientAsync(Socket client, CancellationToken ct)
    {
        try
        {
            using (client)
            {
                if (!VerifyPeerUid(client))
                {
                    return;
                }

                try
                {
                    while (!ct.IsCancellationRequested)
                    {
                        var hdr = await ReadExactOrNullAsync(client, 4, ct);
                        if (hdr == null)
                        {
                            break;
                        }
                        uint len = BinaryPrimitives.ReadUInt32BigEndian(hdr);
                        if (len == 0 || len > MaxFrameBytes)
                        {
                            break;
                        }
                        var body = await ReadExactOrNullAsync(client, (int)len, ct);
                        if (body == null)
                        {
                            break;
                        }

                        byte[] respBytes = await ProcessRequestAsync(body, ct);
                        if (respBytes.Length > MaxFrameBytes)
                        {
                            respBytes = JsonSerializer.SerializeToUtf8Bytes(new { ok = false, status = 500, error = "Response too large" });
                        }

                        var respHdr = new byte[4];
                        BinaryPrimitives.WriteUInt32BigEndian(respHdr, (uint)respBytes.Length);
                        await SendAllAsync(client, respHdr, ct);
                        await SendAllAsync(client, respBytes, ct);
                    }
                }
                catch (OperationCanceledException)
                {
                    // Shutdown
                }
                catch
                {
                    // Clean disconnect on malformed framing
                }
            }
        }
        finally
        {
            _clientSlots.Release();
        }
    }

    private async Task<byte[]> ProcessRequestAsync(byte[] rawRequest, CancellationToken ct)
    {
        JsonElement reqId = default;
        try
        {
            using var doc = JsonDocument.Parse(rawRequest);
            var root = doc.RootElement;
            if (root.TryGetProperty("id", out var idEl))
            {
                reqId = idEl.Clone();
            }
            var method = root.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "") : "";
            var parameters = root.TryGetProperty("params", out var pEl) && pEl.ValueKind == JsonValueKind.Object
                ? pEl
                : default;
            var sessionId = root.TryGetProperty("session_id", out var sEl) ? sEl.GetString() : null;
            var csrfToken = root.TryGetProperty("csrf_token", out var cEl) ? cEl.GetString() : null;

            bool isPublic = method is "ping" or "auth_status" or "auth_auto_session" or "auth_setup" or "auth_login"
                or "google_login_start" or "google_login_poll" or "google_login_complete_2fa";
            SessionInfo? session = null;
            if (!isPublic)
            {
                session = _auth.ValidateSession(sessionId);
                if (session == null)
                {
                    return SerializeError(reqId, 401, "Authentication required.");
                }
                bool isMutating = method is "auth_logout" or "auth_change_password"
                    or "auth_enable_security" or "auth_disable_security"
                    or "totp_begin_enroll" or "totp_confirm_enroll" or "totp_disable"
                    or "google_config_save" or "google_config_disable"
                    or "fim_add" or "fim_remove" or "fim_rebaseline" or "fim_scan"
                    or "alert_update_status" or "lab_run"
                    or "deep_hardware_scan" or "process_kill";
                if (isMutating && !AuthService.ValidateCsrf(session, csrfToken))
                {
                    return SerializeError(reqId, 403, "Invalid or missing CSRF token.");
                }
            }

            var result = await DispatchAsync(method, parameters, session, sessionId, ct);
            return JsonSerializer.SerializeToUtf8Bytes(new { id = reqId, ok = true, status = 200, result });
        }
        catch (DesktopRpcException ex)
        {
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                id = reqId,
                ok = false,
                status = ex.StatusCode,
                error = ex.Message,
                requires_2fa = ex.RequiresTwoFactor
            });
        }
        catch (PythonEngineException ex)
        {
            return SerializeError(reqId, 400, ex.Message);
        }
        catch (Exception)
        {
            return SerializeError(reqId, 500, "Internal engine error.");
        }
    }

    private async Task<object?> DispatchAsync(
        string method,
        JsonElement p,
        SessionInfo? session,
        string? sessionId,
        CancellationToken ct)
    {
        switch (method)
        {
            case "ping":
                return new { status = "pong", mode = "desktop_ipc", open_tcp_ports = 0 };

            case "auth_status":
                return _auth.GetAuthStatus();

            case "auth_auto_session":
            {
                var res = _auth.IssueDirectDesktopSession();
                if (!res.Success || res.SessionId == null)
                {
                    throw new DesktopRpcException(401, res.Error ?? "Authentication required.");
                }
                return new { username = res.Username, session_id = res.SessionId, csrf_token = res.CsrfToken, direct = true };
            }

            case "auth_enable_security":
            {
                var user = GetStr(p, "username") ?? "admin";
                var pass = GetStr(p, "password") ?? "";
                var res = _auth.EnableLoginSecurity(user, pass);
                if (!res.Success || res.SessionId == null)
                {
                    throw new DesktopRpcException(400, res.Error ?? "Failed to enable login security.");
                }
                _auth.Logout(sessionId);
                try { await _python.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_SECURITY_ENABLED", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { username = res.Username, session_id = res.SessionId, csrf_token = res.CsrfToken, login_security_enabled = true };
            }

            case "auth_disable_security":
            {
                var curPw = GetStr(p, "current_password") ?? "";
                var totp = GetStr(p, "code");
                if (!_auth.DisableLoginSecurity(session!.Username, curPw, totp, out var err))
                {
                    throw new DesktopRpcException(400, err);
                }
                _auth.Logout(sessionId);
                var direct = _auth.IssueDirectDesktopSession();
                try { await _python.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_SECURITY_DISABLED", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { username = direct.Username, session_id = direct.SessionId, csrf_token = direct.CsrfToken, login_security_enabled = false };
            }

            case "auth_setup":
            {
                var user = GetStr(p, "username") ?? "admin";
                var pass = GetStr(p, "password") ?? "";
                var res = _auth.SetupInitialPassword(user, pass);
                if (!res.Success)
                {
                    throw new DesktopRpcException(400, res.Error ?? "Setup failed.");
                }
                try { await _python.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_SETUP", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { username = res.Username, session_id = res.SessionId, csrf_token = res.CsrfToken };
            }

            case "auth_login":
            {
                var user = GetStr(p, "username") ?? "";
                var pass = GetStr(p, "password") ?? "";
                var totp = GetStr(p, "totp_code");
                var res = _auth.Login(user, pass, "local-desktop", totp);
                if (res.LockedOut)
                {
                    try { await _python.CallAsync("audit_append", new { actor = user, action = "AUTH_LOGIN", resource = "desktop", outcome = "LOCKED_OUT" }, ct); } catch { }
                    throw new DesktopRpcException(429, $"{res.Error} Retry after {res.RetryAfterSeconds}s.");
                }
                if (res.RequiresTwoFactor)
                {
                    throw new DesktopRpcException(401, res.Error ?? "Two-factor authentication code required.", requiresTwoFactor: true);
                }
                if (!res.Success || res.SessionId == null)
                {
                    try { await _python.CallAsync("audit_append", new { actor = user, action = "AUTH_LOGIN", resource = "desktop", outcome = "FAILURE" }, ct); } catch { }
                    throw new DesktopRpcException(401, res.Error ?? "Invalid username or password.");
                }
                try { await _python.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_LOGIN", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { username = res.Username, session_id = res.SessionId, csrf_token = res.CsrfToken };
            }

            case "totp_begin_enroll":
                return _auth.BeginTotpEnrollment(session!.Username);

            case "totp_confirm_enroll":
            {
                var code = GetStr(p, "code") ?? "";
                if (!_auth.ConfirmTotpEnrollment(session!.Username, code, out var recovery, out var err))
                {
                    throw new DesktopRpcException(400, err);
                }
                try { await _python.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_2FA_ENABLE", resource = session.Username, outcome = "SUCCESS" }, ct); } catch { }
                return new { enabled = true, recovery_codes = recovery };
            }

            case "totp_disable":
            {
                var curPw = GetStr(p, "current_password") ?? "";
                var code = GetStr(p, "code") ?? "";
                if (!_auth.DisableTotp(session!.Username, curPw, code, out var err))
                {
                    try { await _python.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_2FA_DISABLE", resource = session.Username, outcome = "FAILURE" }, ct); } catch { }
                    throw new DesktopRpcException(400, err);
                }
                try { await _python.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_2FA_DISABLE", resource = session.Username, outcome = "SUCCESS" }, ct); } catch { }
                return new { enabled = false };
            }

            case "google_config_get":
            {
                var cfg = _auth.GetGoogleConfig();
                return new
                {
                    configured = cfg.Configured,
                    client_id = cfg.ClientId,
                    has_client_secret = !string.IsNullOrEmpty(cfg.ClientSecret),
                    allowed_email = cfg.AllowedEmail,
                    require_2fa = cfg.Require2fa
                };
            }

            case "google_config_save":
            {
                var cid = GetStr(p, "client_id") ?? "";
                var csec = GetStr(p, "client_secret");
                var email = GetStr(p, "allowed_email") ?? "";
                bool req2fa = !p.TryGetProperty("require_2fa", out var r2) || r2.ValueKind != JsonValueKind.False;
                if (!_auth.SaveGoogleConfig(cid, csec, email, req2fa, out var err))
                {
                    throw new DesktopRpcException(400, err);
                }
                try { await _python.CallAsync("audit_append", new { actor = session!.Username, action = "AUTH_GOOGLE_CONFIG", resource = email, outcome = "SAVED" }, ct); } catch { }
                return new { configured = true, allowed_email = email, require_2fa = req2fa };
            }

            case "google_config_disable":
            {
                _auth.DisableGoogleConfig();
                try { await _python.CallAsync("audit_append", new { actor = session!.Username, action = "AUTH_GOOGLE_CONFIG", resource = "google", outcome = "DISABLED" }, ct); } catch { }
                return new { configured = false };
            }

            case "google_login_start":
                return _google.StartFlow();

            case "google_login_poll":
            {
                var fid = GetStr(p, "flow_id") ?? "";
                return _google.PollFlow(fid);
            }

            case "google_login_complete_2fa":
            {
                var ticket = GetStr(p, "ticket") ?? "";
                var code = GetStr(p, "code") ?? "";
                var res = _auth.CompleteGoogleTwoFactor(ticket, code, "local-desktop");
                if (res.LockedOut)
                {
                    throw new DesktopRpcException(429, $"{res.Error} Retry after {res.RetryAfterSeconds}s.");
                }
                if (!res.Success || res.SessionId == null)
                {
                    try { await _python.CallAsync("audit_append", new { actor = "google-oauth", action = "AUTH_GOOGLE_2FA", resource = "desktop", outcome = "FAILURE" }, ct); } catch { }
                    throw new DesktopRpcException(401, res.Error ?? "2FA verification failed.");
                }
                try { await _python.CallAsync("audit_append", new { actor = res.Username, action = "AUTH_GOOGLE_2FA", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { username = res.Username, session_id = res.SessionId, csrf_token = res.CsrfToken };
            }

            case "auth_logout":
                _auth.Logout(sessionId);
                try { await _python.CallAsync("audit_append", new { actor = session?.Username ?? "desktop", action = "AUTH_LOGOUT", resource = "desktop", outcome = "SUCCESS" }, ct); } catch { }
                return new { status = "logged_out" };

            case "auth_change_password":
            {
                var cur = GetStr(p, "current_password") ?? "";
                var next = GetStr(p, "new_password") ?? "";
                if (!_auth.ChangePassword(session!.Username, cur, next, out var err))
                {
                    throw new DesktopRpcException(400, err);
                }
                try { await _python.CallAsync("audit_append", new { actor = session.Username, action = "AUTH_CHANGE_PASSWORD", resource = session.Username, outcome = "SUCCESS" }, ct); } catch { }
                return new { status = "password_updated" };
            }

            case "get_live_frame":
            {
                var frame = _collector.GetDesktopFrameData();
                using var snapDoc = JsonDocument.Parse(frame.SnapshotJson);
                var snapRoot = snapDoc.RootElement.Clone();
                using var liveHwDoc = JsonDocument.Parse(frame.LiveHwJson);
                var liveHwRoot = liveHwDoc.RootElement.Clone();
                TelemetryTickSummary? latestSummary = frame.History.Length > 0
                    ? frame.History[^1]
                    : new TelemetryTickSummary
                    {
                        TimestampEpochMs = snapRoot.TryGetProperty("timestamp_epoch_ms", out var ts) ? ts.GetInt64() : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        TotalCpuPercent = snapRoot.TryGetProperty("total_cpu_percent", out var cpu) ? cpu.GetDouble() : 0.0,
                        MemUsedPercent = snapRoot.TryGetProperty("mem_used_percent", out var mp) ? mp.GetDouble() : 0.0,
                        MemUsedKb = snapRoot.TryGetProperty("mem_used_kb", out var mu) ? mu.GetInt64() : 0,
                        MemTotalKb = snapRoot.TryGetProperty("mem_total_kb", out var mt) ? mt.GetInt64() : 0,
                        ProcessCount = snapRoot.TryGetProperty("process_count", out var pc) ? pc.GetInt32() : 0,
                        ZombieCount = snapRoot.TryGetProperty("zombie_count", out var zc) ? zc.GetInt32() : 0,
                        OpenAlerts = frame.OpenAlerts,
                        FimWatchCount = frame.FimWatchCount
                    };
                return new
                {
                    snapshot = snapRoot,
                    live_hw = liveHwRoot,
                    summary = latestSummary,
                    history = frame.History,
                    collect_ms = frame.CollectMs,
                    server_rss_mb = frame.ServerRssMb
                };
            }

            case "get_zombies":
                return JsonDocument.Parse(_native.DetectZombiesJson()).RootElement.Clone();

            case "get_syscall_demo":
                return JsonDocument.Parse(_native.RunSyscallDemoJson()).RootElement.Clone();

            case "get_device_specs":
                return JsonDocument.Parse(_native.GetDeviceSpecsJson()).RootElement.Clone();

            case "get_hardware_inventory":
                return await _python.CallAsync("hardware_inventory", new { }, ct, timeoutSeconds: 15);

            case "analytics_summary":
            {
                var window = (GetStr(p, "window") ?? "live").Trim().ToLowerInvariant();
                if (window is not ("live" or "24h" or "7d" or "30d"))
                {
                    throw new DesktopRpcException(400, "Invalid analytics window. Allowed: live, 24h, 7d, 30d.");
                }
                return await _python.CallAsync("analytics_summary", new { window }, ct, timeoutSeconds: 15);
            }

            case "deep_hardware_scan":
                return await _python.CallAsync("deep_hardware_scan", new { actor = session!.Username }, ct, timeoutSeconds: 55);

            case "process_kill":
            {
                if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("pid", out var pidEl) || pidEl.ValueKind != JsonValueKind.Number || !pidEl.TryGetInt32(out int targetPid) || targetPid <= 1)
                {
                    throw new DesktopRpcException(400, "Valid process PID (> 1) is required.");
                }
                if (targetPid == Environment.ProcessId)
                {
                    throw new DesktopRpcException(400, "Refusing to terminate SentinelOS engine process.");
                }
                string sigName = (GetStr(p, "signal") ?? "SIGTERM").Trim().ToUpperInvariant();
                if (sigName is not ("SIGTERM" or "SIGKILL" or "SIGCHLD"))
                {
                    throw new DesktopRpcException(400, "Unsupported signal. Allowed: SIGTERM, SIGKILL, SIGCHLD.");
                }
                bool useSudo = p.TryGetProperty("use_sudo", out var sudoEl) && sudoEl.ValueKind == JsonValueKind.True;
                return await _python.CallAsync(
                    "process_kill",
                    new
                    {
                        pid = targetPid,
                        signal = sigName,
                        use_sudo = useSudo,
                        actor = session!.Username,
                        protected_pids = new[] { Environment.ProcessId }
                    },
                    ct,
                    timeoutSeconds: useSudo ? 55 : 15);
            }

            case "fim_list":
                return await _python.CallAsync("fim_list", new { }, ct);

            case "fim_add":
            {
                var path = GetStr(p, "path") ?? "";
                var res = await _python.CallAsync("fim_add", new { path, actor = session!.Username }, ct);
                if (res.TryGetProperty("baseline", out var b) && b.TryGetProperty("path", out var bp))
                {
                    var canon = bp.GetString();
                    if (!string.IsNullOrEmpty(canon)) _collector.SyncWatchAdded(canon);
                }
                return res;
            }

            case "fim_rebaseline":
            {
                var path = GetStr(p, "path") ?? "";
                var res = await _python.CallAsync("fim_rebaseline", new { path, actor = session!.Username }, ct);
                if (res.TryGetProperty("baseline", out var b) && b.TryGetProperty("path", out var bp))
                {
                    var canon = bp.GetString();
                    if (!string.IsNullOrEmpty(canon)) _collector.SyncWatchAdded(canon);
                }
                return res;
            }

            case "fim_remove":
            {
                var path = GetStr(p, "path") ?? "";
                var res = await _python.CallAsync("fim_remove", new { path, actor = session!.Username }, ct);
                _collector.SyncWatchRemoved(Path.GetFullPath(path));
                return res;
            }

            case "fim_scan":
                return await _python.CallAsync("fim_scan", new { bypass_cooldown = true }, ct);

            case "alerts_list":
                return await _python.CallAsync("alerts_list", new
                {
                    severity = GetStr(p, "severity"),
                    status = GetStr(p, "status"),
                    search = GetStr(p, "search"),
                    limit = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("limit", out var limAlerts) ? limAlerts.GetInt32() : 200
                }, ct);

            case "alert_update_status":
            {
                int id = p.GetProperty("id").GetInt32();
                string st = GetStr(p, "status") ?? "";
                return await _python.CallAsync("alert_update_status", new { id, status = st, actor = session!.Username }, ct);
            }

            case "audit_list":
                return await _python.CallAsync("audit_list", new
                {
                    limit = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("limit", out var limAudit) ? limAudit.GetInt32() : 100
                }, ct);

            case "audit_verify":
                return await _python.CallAsync("audit_verify", new { }, ct);

            case "export_report":
            {
                var fmt = GetStr(p, "format") ?? "json";
                return await _python.CallAsync("export_report", new { format = fmt, actor = session!.Username }, ct);
            }

            case "lab_run":
            {
                var scenario = GetStr(p, "scenario") ?? "all";
                return await _python.CallAsync("lab_run", new { scenario, actor = session!.Username }, ct);
            }

            default:
                throw new DesktopRpcException(400, $"Unknown desktop IPC method: {method}");
        }
    }

    private static string? GetStr(JsonElement p, string name)
    {
        if (p.ValueKind != JsonValueKind.Object) return null;
        if (!p.TryGetProperty(name, out var prop)) return null;
        return prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;
    }

    private static byte[] SerializeError(JsonElement reqId, int statusCode, string message)
    {
        return JsonSerializer.SerializeToUtf8Bytes(new { id = reqId, ok = false, status = statusCode, error = message });
    }

    private static async Task SendAllAsync(Socket sock, byte[] data, CancellationToken ct)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int sent = await sock.SendAsync(data.AsMemory(offset), SocketFlags.None, ct);
            if (sent <= 0) throw new IOException("Socket closed");
            offset += sent;
        }
    }

    private static async Task<byte[]?> ReadExactOrNullAsync(Socket sock, int length, CancellationToken ct)
    {
        var buffer = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await sock.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, ct);
            if (read <= 0)
            {
                return offset == 0 ? null : throw new IOException("Truncated frame");
            }
            offset += read;
        }
        return buffer;
    }

    private sealed class DesktopRpcException : Exception
    {
        public int StatusCode { get; }
        public bool RequiresTwoFactor { get; }
        public DesktopRpcException(int statusCode, string message, bool requiresTwoFactor = false) : base(message)
        {
            StatusCode = statusCode;
            RequiresTwoFactor = requiresTwoFactor;
        }
    }
}
