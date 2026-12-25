using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelOS.Server.Models;

namespace SentinelOS.Server.Services;

/// <summary>
/// Optional Google Account Sign-In using OAuth 2.0 Authorization Code + PKCE (S256),
/// ephemeral loopback TcpListener callback (RFC 8252), and RS256 OIDC id_token verification.
/// </summary>
public sealed class GoogleOAuthService
{
    private const string GoogleAuthUrl = "https://accounts.google.com/o/oauth2/v2/auth";
    private const string GoogleTokenUrl = "https://oauth2.googleapis.com/token";
    private const string GoogleJwksUrl = "https://www.googleapis.com/oauth2/v3/certs";

    private readonly AuthService _auth;
    private readonly PythonEngineClient _python;
    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<string, OAuthFlowState> _flows = new();

    private sealed class OAuthFlowState
    {
        public required string FlowId { get; init; }
        public required string State { get; init; }
        public required string Nonce { get; init; }
        public required string CodeVerifier { get; init; }
        public required string RedirectUri { get; init; }
        public required string ClientId { get; init; }
        public required string ClientSecret { get; init; }
        public DateTimeOffset ExpiresAt { get; init; }
        public string Status { get; set; } = "pending"; // pending | authenticated | requires_2fa | error
        public AuthResult? AuthResult { get; set; }
        public string? Error { get; set; }
        public string? VerifiedEmail { get; set; }
    }

    public GoogleOAuthService(AuthService auth, PythonEngineClient python)
    {
        _auth = auth;
        _python = python;
        bool isLoopbackTest = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("SENTINEL_TEST_OIDC_BASE"));
        _http = new HttpClient(new HttpClientHandler
        {
            UseProxy = !isLoopbackTest,
            AllowAutoRedirect = false
        })
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    private static (string AuthUrl, string TokenUrl, string JwksUrl, string? TestIssuer) ResolveEndpoints()
    {
        var testBase = Environment.GetEnvironmentVariable("SENTINEL_TEST_OIDC_BASE");
        if (!string.IsNullOrWhiteSpace(testBase) &&
            testBase.StartsWith("http://127.0.0.1:", StringComparison.Ordinal))
        {
            string b = testBase.TrimEnd('/');
            return ($"{b}/auth", $"{b}/token", $"{b}/certs", b);
        }
        return (GoogleAuthUrl, GoogleTokenUrl, GoogleJwksUrl, null);
    }

    public object StartFlow()
    {
        var cfg = _auth.GetGoogleConfig();
        if (!cfg.Configured)
        {
            throw new InvalidOperationException("Google Sign-In is not configured.");
        }

        // Prune expired flows
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _flows)
        {
            if (kv.Value.ExpiresAt < now)
            {
                _flows.TryRemove(kv.Key, out _);
            }
        }
        if (_flows.Count >= 32)
        {
            throw new InvalidOperationException("Too many concurrent sign-in flows. Please retry shortly.");
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        string flowId = Base64Url(RandomNumberGenerator.GetBytes(24));
        string state = Base64Url(RandomNumberGenerator.GetBytes(24));
        string nonce = Base64Url(RandomNumberGenerator.GetBytes(24));
        string verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        string challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        string redirectUri = $"http://127.0.0.1:{port}/oauth/callback";

        var flow = new OAuthFlowState
        {
            FlowId = flowId,
            State = state,
            Nonce = nonce,
            CodeVerifier = verifier,
            RedirectUri = redirectUri,
            ClientId = cfg.ClientId,
            ClientSecret = cfg.ClientSecret,
            ExpiresAt = now.AddSeconds(120)
        };
        _flows[flowId] = flow;

        var endpoints = ResolveEndpoints();
        var query = string.Join("&", new[]
        {
            $"client_id={Uri.EscapeDataString(cfg.ClientId)}",
            $"redirect_uri={Uri.EscapeDataString(redirectUri)}",
            "response_type=code",
            $"scope={Uri.EscapeDataString("openid email profile")}",
            $"state={Uri.EscapeDataString(state)}",
            $"nonce={Uri.EscapeDataString(nonce)}",
            $"code_challenge={Uri.EscapeDataString(challenge)}",
            "code_challenge_method=S256",
            "prompt=select_account"
        });
        string authUrl = $"{endpoints.AuthUrl}?{query}";

        _ = Task.Run(() => RunCallbackListenerAsync(listener, flow, endpoints));

        return new
        {
            flow_id = flowId,
            auth_url = authUrl,
            redirect_uri = redirectUri
        };
    }

    public object PollFlow(string flowId)
    {
        if (string.IsNullOrWhiteSpace(flowId) || !_flows.TryGetValue(flowId, out var flow))
        {
            return new { status = "error", error = "Unknown or expired OAuth flow." };
        }
        if (flow.Status == "pending" && flow.ExpiresAt < DateTimeOffset.UtcNow)
        {
            flow.Status = "error";
            flow.Error = "Google Sign-In timed out.";
        }

        if (flow.Status == "pending")
        {
            return new { status = "pending" };
        }

        _flows.TryRemove(flowId, out _);
        if (flow.Status == "authenticated" && flow.AuthResult != null)
        {
            return new
            {
                status = "authenticated",
                username = flow.AuthResult.Username,
                session_id = flow.AuthResult.SessionId,
                csrf_token = flow.AuthResult.CsrfToken,
                email = flow.VerifiedEmail
            };
        }
        if (flow.Status == "requires_2fa" && flow.AuthResult != null)
        {
            return new
            {
                status = "requires_2fa",
                pending_ticket = flow.AuthResult.PendingTicket,
                username = flow.AuthResult.Username,
                email = flow.VerifiedEmail
            };
        }
        return new { status = "error", error = flow.Error ?? "Google Sign-In failed." };
    }

    private async Task RunCallbackListenerAsync(
        TcpListener listener,
        OAuthFlowState flow,
        (string AuthUrl, string TokenUrl, string JwksUrl, string? TestIssuer) endpoints)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(120));
            using TcpClient tcp = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = tcp.GetStream();

            try
            {
                var buf = new byte[16384];
                int total = 0;
                while (total < buf.Length)
                {
                    int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), cts.Token);
                    if (n <= 0) break;
                    total += n;
                    var partial = Encoding.ASCII.GetString(buf, 0, total);
                    if (partial.Contains("\r\n\r\n", StringComparison.Ordinal)) break;
                }

                string reqText = Encoding.ASCII.GetString(buf, 0, total);
                string firstLine = reqText.Split("\r\n", 2)[0];
                string[] parts = firstLine.Split(' ');
                if (parts.Length < 2 || !parts[1].StartsWith("/oauth/callback", StringComparison.Ordinal))
                {
                    await WriteHtmlResponseAsync(stream, 404, "Not Found");
                    flow.Status = "error";
                    flow.Error = "Invalid OAuth callback path.";
                    return;
                }

                var qIdx = parts[1].IndexOf('?');
                var queryParams = ParseQuery(qIdx >= 0 ? parts[1][(qIdx + 1)..] : "");

                if (queryParams.TryGetValue("error", out var oauthErr))
                {
                    await WriteHtmlResponseAsync(stream, 400, "Google Sign-In was cancelled or denied. You may close this window.");
                    flow.Status = "error";
                    flow.Error = $"Google OAuth error: {oauthErr}";
                    return;
                }

                queryParams.TryGetValue("state", out var gotState);
                queryParams.TryGetValue("code", out var code);

                if (!FixedTimeStringEquals(gotState ?? "", flow.State))
                {
                    await WriteHtmlResponseAsync(stream, 403, "Invalid OAuth state parameter (CSRF protection).");
                    flow.Status = "error";
                    flow.Error = "OAuth state mismatch (CSRF check failed).";
                    return;
                }

                if (string.IsNullOrWhiteSpace(code))
                {
                    await WriteHtmlResponseAsync(stream, 400, "Missing authorization code.");
                    flow.Status = "error";
                    flow.Error = "Missing authorization code.";
                    return;
                }

                string email = await ExchangeAndVerifyIdTokenAsync(flow, code, endpoints, cts.Token);
                flow.VerifiedEmail = email;

                var authRes = _auth.CompleteGoogleIdentity(email, "google-oauth");
                flow.AuthResult = authRes;
                if (authRes.Success)
                {
                    flow.Status = "authenticated";
                    try { await _python.CallAsync("audit_append", new { actor = authRes.Username, action = "AUTH_GOOGLE_LOGIN", resource = email, outcome = "SUCCESS" }); } catch { }
                    await WriteHtmlResponseAsync(stream, 200, "Google Sign-In complete! Return to the SentinelOS Lite window.");
                }
                else if (authRes.RequiresTwoFactor)
                {
                    flow.Status = "requires_2fa";
                    try { await _python.CallAsync("audit_append", new { actor = authRes.Username, action = "AUTH_GOOGLE_LOGIN", resource = email, outcome = "REQUIRES_2FA" }); } catch { }
                    await WriteHtmlResponseAsync(stream, 200, "Google identity verified. Return to SentinelOS Lite to enter your 2FA code.");
                }
                else
                {
                    flow.Status = "error";
                    flow.Error = authRes.Error ?? "Unauthorized Google account.";
                    try { await _python.CallAsync("audit_append", new { actor = "google-oauth", action = "AUTH_GOOGLE_LOGIN", resource = email, outcome = "DENIED" }); } catch { }
                    await WriteHtmlResponseAsync(stream, 403, "Google account is not authorized for this host.");
                }
            }
            catch (Exception innerEx)
            {
                flow.Status = "error";
                flow.Error = innerEx.Message;
                try { await WriteHtmlResponseAsync(stream, 500, "Google Sign-In verification failed."); } catch { }
            }
        }
        catch (OperationCanceledException)
        {
            if (flow.Status == "pending")
            {
                flow.Status = "error";
                flow.Error = "Google Sign-In timed out waiting for browser callback.";
            }
        }
        catch (Exception ex)
        {
            flow.Status = "error";
            flow.Error = ex.Message;
            try
            {
                if (listener.Server.IsBound)
                {
                    // Stream may still be open if tcp was accepted before error
                }
            }
            catch { }
        }
        finally
        {
            try { listener.Stop(); } catch { }
        }
    }

    private async Task<string> ExchangeAndVerifyIdTokenAsync(
        OAuthFlowState flow,
        string code,
        (string AuthUrl, string TokenUrl, string JwksUrl, string? TestIssuer) endpoints,
        CancellationToken ct)
    {
        var formFields = new Dictionary<string, string>
        {
            ["code"] = code,
            ["client_id"] = flow.ClientId,
            ["code_verifier"] = flow.CodeVerifier,
            ["redirect_uri"] = flow.RedirectUri,
            ["grant_type"] = "authorization_code"
        };
        if (!string.IsNullOrEmpty(flow.ClientSecret))
        {
            formFields["client_secret"] = flow.ClientSecret;
        }

        using var tokenResp = await _http.PostAsync(endpoints.TokenUrl, new FormUrlEncodedContent(formFields), ct);
        string tokenBody = await tokenResp.Content.ReadAsStringAsync(ct);
        if (!tokenResp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Token exchange failed ({(int)tokenResp.StatusCode}).");
        }

        using var tokenDoc = JsonDocument.Parse(tokenBody);
        if (!tokenDoc.RootElement.TryGetProperty("id_token", out var idTokEl) ||
            idTokEl.ValueKind != JsonValueKind.String)
        {
            throw new InvalidOperationException("OAuth token response missing id_token.");
        }

        string idToken = idTokEl.GetString()!;
        return await VerifyRs256IdTokenAsync(idToken, flow.ClientId, flow.Nonce, endpoints.JwksUrl, endpoints.TestIssuer, ct);
    }

    private async Task<string> VerifyRs256IdTokenAsync(
        string jwt,
        string expectedAud,
        string expectedNonce,
        string jwksUrl,
        string? testIssuer,
        CancellationToken ct)
    {
        string[] segments = jwt.Split('.');
        if (segments.Length != 3)
        {
            throw new InvalidOperationException("Malformed OIDC id_token.");
        }

        using var hdrDoc = JsonDocument.Parse(Base64UrlDecode(segments[0]));
        string alg = hdrDoc.RootElement.TryGetProperty("alg", out var algEl) ? (algEl.GetString() ?? "") : "";
        string kid = hdrDoc.RootElement.TryGetProperty("kid", out var kidEl) ? (kidEl.GetString() ?? "") : "";
        if (!string.Equals(alg, "RS256", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Unsupported id_token algorithm: {alg}");
        }

        string jwksJson = await _http.GetStringAsync(jwksUrl, ct);
        using var jwksDoc = JsonDocument.Parse(jwksJson);
        if (!jwksDoc.RootElement.TryGetProperty("keys", out var keysEl) || keysEl.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidOperationException("Invalid JWKS response.");
        }

        JsonElement? matchedKey = null;
        foreach (var k in keysEl.EnumerateArray())
        {
            string kKid = k.TryGetProperty("kid", out var kp) ? (kp.GetString() ?? "") : "";
            string kKty = k.TryGetProperty("kty", out var ktp) ? (ktp.GetString() ?? "") : "";
            if (kKty == "RSA" && (string.IsNullOrEmpty(kid) || kKid == kid))
            {
                matchedKey = k;
                break;
            }
        }
        if (matchedKey == null)
        {
            throw new InvalidOperationException("No matching RSA signing key found in JWKS.");
        }

        var rsaParams = new RSAParameters
        {
            Modulus = Base64UrlDecode(matchedKey.Value.GetProperty("n").GetString()!),
            Exponent = Base64UrlDecode(matchedKey.Value.GetProperty("e").GetString()!)
        };
        using var rsa = RSA.Create();
        rsa.ImportParameters(rsaParams);

        byte[] signedData = Encoding.ASCII.GetBytes($"{segments[0]}.{segments[1]}");
        byte[] sigBytes = Base64UrlDecode(segments[2]);
        if (!rsa.VerifyData(signedData, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            throw new InvalidOperationException("OIDC id_token RS256 signature verification failed.");
        }

        using var payloadDoc = JsonDocument.Parse(Base64UrlDecode(segments[1]));
        var p = payloadDoc.RootElement;

        string iss = p.TryGetProperty("iss", out var issEl) ? (issEl.GetString() ?? "") : "";
        bool validIss = iss is "https://accounts.google.com" or "accounts.google.com" ||
                        (testIssuer != null && string.Equals(iss, testIssuer, StringComparison.Ordinal));
        if (!validIss)
        {
            throw new InvalidOperationException($"Untrusted OIDC issuer: {iss}");
        }

        string aud = p.TryGetProperty("aud", out var audEl) ? (audEl.GetString() ?? "") : "";
        if (!string.Equals(aud, expectedAud, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("OIDC id_token audience mismatch.");
        }

        long exp = p.TryGetProperty("exp", out var expEl) ? expEl.GetInt64() : 0;
        if (exp <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60)
        {
            throw new InvalidOperationException("OIDC id_token has expired.");
        }

        string nonce = p.TryGetProperty("nonce", out var nonceEl) ? (nonceEl.GetString() ?? "") : "";
        if (!FixedTimeStringEquals(nonce, expectedNonce))
        {
            throw new InvalidOperationException("OIDC id_token nonce mismatch.");
        }

        bool emailVerified = p.TryGetProperty("email_verified", out var evEl) && evEl.ValueKind == JsonValueKind.True;
        if (!emailVerified)
        {
            throw new InvalidOperationException("Google email address is not verified.");
        }

        string email = p.TryGetProperty("email", out var emEl) ? (emEl.GetString() ?? "") : "";
        if (string.IsNullOrWhiteSpace(email))
        {
            throw new InvalidOperationException("OIDC id_token missing email claim.");
        }

        return email;
    }

    private static async Task WriteHtmlResponseAsync(NetworkStream stream, int code, string message)
    {
        string safe = WebUtility.HtmlEncode(message);
        string body = $"<!doctype html><html><body style=\"font-family:sans-serif;background:#0b101b;color:#e6edf7;padding:40px;\"><h2>SentinelOS Lite</h2><p>{safe}</p></body></html>";
        byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
        string statusText = code == 200 ? "OK" : "Error";
        string hdr = $"HTTP/1.1 {code} {statusText}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
        byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
        await stream.WriteAsync(hdrBytes);
        await stream.WriteAsync(bodyBytes);
        await stream.FlushAsync();
    }

    private static Dictionary<string, string> ParseQuery(string q)
    {
        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq < 0) continue;
            string k = Uri.UnescapeDataString(pair[..eq].Replace('+', ' '));
            string v = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            dict[k] = v;
        }
        return dict;
    }

    private static bool FixedTimeStringEquals(string a, string b)
    {
        byte[] ba = Encoding.UTF8.GetBytes(a);
        byte[] bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static string Base64Url(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static byte[] Base64UrlDecode(string input)
    {
        string s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}
