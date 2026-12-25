using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelOS.Server.Models;

namespace SentinelOS.Server.Services;

public sealed class AuthService
{
    public const string SessionCookieName = "sentinel_sid";
    private const int Pbkdf2Iterations = 600_000;
    private const int RecoveryIterations = 100_000;
    private const int MaxFailures = 5;
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan AbsoluteTimeout = TimeSpan.FromHours(8);

    private readonly string _authFilePath;
    private readonly object _fileLock = new();
    private StoredCredential? _credential;

    private readonly ConcurrentDictionary<string, SessionInfo> _sessions = new();
    private readonly ConcurrentDictionary<string, AttemptTracker> _attempts = new();
    private readonly ConcurrentDictionary<string, PendingTotpSetup> _pendingEnrollments = new();
    private readonly ConcurrentDictionary<string, PendingGoogle2fa> _pendingGoogle2fa = new();

    private sealed class RecoveryHashEntry
    {
        public string SaltBase64 { get; set; } = "";
        public string HashBase64 { get; set; } = "";
    }

    private sealed class StoredCredential
    {
        public bool LoginSecurityEnabled { get; set; } = false;
        public string Username { get; set; } = "admin";
        public string SaltBase64 { get; set; } = "";
        public string HashBase64 { get; set; } = "";
        public int Iterations { get; set; } = Pbkdf2Iterations;

        public bool TotpEnabled { get; set; }
        public string TotpSecretBase32 { get; set; } = "";
        public long LastUsedTotpStep { get; set; } = -1;
        public List<RecoveryHashEntry> RecoveryCodeHashes { get; set; } = new();

        public string GoogleClientId { get; set; } = "";
        public string GoogleClientSecret { get; set; } = "";
        public string AllowedGoogleEmail { get; set; } = "";
        public bool Require2faOnGoogleLogin { get; set; } = true;
    }

    private sealed class AttemptTracker
    {
        public readonly object LockObj = new();
        public int Failures;
        public DateTimeOffset WindowStart = DateTimeOffset.UtcNow;
        public DateTimeOffset? LockedUntil;
    }

    private sealed record PendingTotpSetup(string SecretBase32, List<string> RecoveryCodes, DateTimeOffset ExpiresAt);
    private sealed record PendingGoogle2fa(string Username, string Email, DateTimeOffset ExpiresAt);

    public bool IsInitialized
    {
        get { lock (_fileLock) { return _credential != null; } }
    }

    public bool IsLoginSecurityEnabled
    {
        get { lock (_fileLock) { return _credential != null && _credential.LoginSecurityEnabled; } }
    }

    public string ConfiguredUsername
    {
        get { lock (_fileLock) { return _credential?.Username ?? "admin"; } }
    }

    public AuthService(string dataDir, bool allowInteractiveBootstrap = false)
    {
        Directory.CreateDirectory(dataDir);
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(dataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        _authFilePath = Path.Combine(dataDir, "auth.json");
        _credential = LoadOrBootstrap(allowInteractiveBootstrap);
    }

    public object GetAuthStatus()
    {
        lock (_fileLock)
        {
            return new
            {
                initialized = _credential != null,
                login_security_enabled = _credential != null && _credential.LoginSecurityEnabled,
                username = _credential?.Username ?? "admin",
                totp_enabled = _credential?.TotpEnabled ?? false,
                recovery_codes_remaining = _credential?.RecoveryCodeHashes.Count ?? 0,
                google_configured = IsGoogleConfiguredLocked(_credential),
                allowed_google_email = _credential?.AllowedGoogleEmail ?? "",
                require_2fa_on_google = _credential?.Require2faOnGoogleLogin ?? true
            };
        }
    }

    private static bool IsGoogleConfiguredLocked(StoredCredential? cred)
    {
        return cred != null
            && !string.IsNullOrWhiteSpace(cred.GoogleClientId)
            && !string.IsNullOrWhiteSpace(cred.AllowedGoogleEmail);
    }

    private StoredCredential? LoadOrBootstrap(bool allowInteractiveBootstrap)
    {
        lock (_fileLock)
        {
            if (File.Exists(_authFilePath))
            {
                if (OperatingSystem.IsLinux())
                {
                    File.SetUnixFileMode(_authFilePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                var json = File.ReadAllText(_authFilePath);
                StoredCredential? parsed;
                try
                {
                    parsed = JsonSerializer.Deserialize<StoredCredential>(json);
                }
                catch (JsonException)
                {
                    Console.Error.WriteLine("[SentinelOS Lite] Corrupted auth.json detected; refusing to fail open.");
                    throw new InvalidOperationException("Corrupted auth.json detected; refusing to fail open. Run 'sentinel-os --reset-password' to reset.");
                }
                if (parsed == null || string.IsNullOrEmpty(parsed.SaltBase64) || string.IsNullOrEmpty(parsed.HashBase64))
                {
                    Console.Error.WriteLine("[SentinelOS Lite] Incomplete auth.json detected; refusing to fail open.");
                    throw new InvalidOperationException("Incomplete auth.json detected; refusing to fail open. Run 'sentinel-os --reset-password' to reset.");
                }
                if (parsed.LoginSecurityEnabled)
                {
                    parsed.RecoveryCodeHashes ??= new List<RecoveryHashEntry>();
                    return parsed;
                }

                File.Delete(_authFilePath);
                Console.Error.WriteLine("[SentinelOS Lite] Migrated legacy auth.json to opt-in login security (disabled by default). Enable login security anytime from the in-app Security Panel.");
            }

            var envPass = Environment.GetEnvironmentVariable("SENTINEL_INIT_PASSWORD");
            if (string.IsNullOrEmpty(envPass) && allowInteractiveBootstrap)
            {
                return null;
            }

            bool usedGenerated = string.IsNullOrEmpty(envPass);
            string initialPassword = usedGenerated ? GenerateStrongPassword(16) : envPass!;
            var cred = CreateCredential("admin", initialPassword);
            SaveCredential(cred);

            if (usedGenerated)
            {
                Console.Error.WriteLine("============================================================");
                Console.Error.WriteLine("[SentinelOS Lite] Initial Admin Credentials Created");
                Console.Error.WriteLine("  Username : admin");
                Console.Error.WriteLine($"  Password : {initialPassword}");
                Console.Error.WriteLine("  (Printed once; stored as PBKDF2-SHA256 600k hash in 0600 auth.json)");
                Console.Error.WriteLine("============================================================");
            }
            return cred;
        }
    }

    public AuthResult SetupInitialPassword(string username, string password)
    {
        var cleanUser = string.IsNullOrWhiteSpace(username) ? "admin" : username.Trim();
        if (cleanUser.Length < 3 || cleanUser.Length > 64)
        {
            return new AuthResult { Success = false, Error = "Username must be 3-64 characters." };
        }
        if (string.IsNullOrEmpty(password) || password.Length < 10)
        {
            return new AuthResult { Success = false, Error = "Password must be at least 10 characters." };
        }

        StoredCredential created;
        lock (_fileLock)
        {
            if (_credential != null)
            {
                return new AuthResult { Success = false, Error = "Operator account is already initialized." };
            }
            created = CreateCredential(cleanUser, password);
            SaveCredential(created);
            _credential = created;
        }

        return IssueSession(created.Username);
    }

    public AuthResult IssueDirectDesktopSession()
    {
        lock (_fileLock)
        {
            if (_credential != null && _credential.LoginSecurityEnabled)
            {
                return new AuthResult
                {
                    Success = false,
                    Error = "Login security is enabled. Authentication required."
                };
            }
        }
        return IssueSession("local-operator");
    }

    public AuthResult EnableLoginSecurity(string username, string password)
    {
        return SetupInitialPassword(username, password);
    }

    public bool DisableLoginSecurity(string username, string currentPassword, string? totpCode, out string error)
    {
        lock (_fileLock)
        {
            if (_credential == null || !_credential.LoginSecurityEnabled)
            {
                error = "Login security is already disabled.";
                return false;
            }
            if (!string.Equals(username, _credential.Username, StringComparison.Ordinal) ||
                !VerifyPassword(currentPassword, _credential))
            {
                error = "Current password is incorrect.";
                return false;
            }
            if (_credential.TotpEnabled)
            {
                if (string.IsNullOrWhiteSpace(totpCode) || !VerifySecondFactorLocked(_credential, totpCode))
                {
                    error = "Valid 2FA or recovery code is required to disable login security.";
                    return false;
                }
            }

            _credential = null;
            if (File.Exists(_authFilePath))
            {
                File.Delete(_authFilePath);
            }
            _pendingEnrollments.Clear();
            _pendingGoogle2fa.Clear();
            error = "";
            return true;
        }
    }

    private AuthResult IssueSession(string username)
    {
        PruneExpiredSessions();
        var now = DateTimeOffset.UtcNow;
        string sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string csrfToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

        var session = new SessionInfo
        {
            SessionId = sessionId,
            CsrfToken = csrfToken,
            Username = username,
            CreatedAt = now,
            LastSeenAt = now
        };
        _sessions[sessionId] = session;

        return new AuthResult
        {
            Success = true,
            SessionId = sessionId,
            CsrfToken = csrfToken,
            Username = username
        };
    }

    private static string GenerateStrongPassword(int length)
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*";
        var chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }
        return new string(chars);
    }

    private static StoredCredential CreateCredential(string username, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            32);

        return new StoredCredential
        {
            LoginSecurityEnabled = true,
            Username = username,
            SaltBase64 = Convert.ToBase64String(salt),
            HashBase64 = Convert.ToBase64String(hash),
            Iterations = Pbkdf2Iterations
        };
    }

    private static RecoveryHashEntry HashRecoveryCode(string code)
    {
        var normalized = code.Trim().ToUpperInvariant();
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(normalized),
            salt,
            RecoveryIterations,
            HashAlgorithmName.SHA256,
            32);
        return new RecoveryHashEntry
        {
            SaltBase64 = Convert.ToBase64String(salt),
            HashBase64 = Convert.ToBase64String(hash)
        };
    }

    private static bool VerifyRecoveryCode(string rawCode, RecoveryHashEntry entry)
    {
        var normalized = rawCode.Trim().ToUpperInvariant();
        var salt = Convert.FromBase64String(entry.SaltBase64);
        var expected = Convert.FromBase64String(entry.HashBase64);
        var actual = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(normalized),
            salt,
            RecoveryIterations,
            HashAlgorithmName.SHA256,
            expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    private void SaveCredential(StoredCredential cred)
    {
        var json = JsonSerializer.Serialize(cred, new JsonSerializerOptions { WriteIndented = true });
        // Create the file as 0600 from the start and swap it in atomically, so credentials are
        // never briefly readable under the umask and a crash cannot leave a truncated auth.json.
        string tmpPath = $"{_authFilePath}.{Guid.NewGuid():N}.tmp";
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None
        };
        if (OperatingSystem.IsLinux())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        try
        {
            using (var stream = new FileStream(tmpPath, options))
            {
                stream.Write(Encoding.UTF8.GetBytes(json));
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmpPath, _authFilePath, overwrite: true);
        }
        catch
        {
            File.Delete(tmpPath);
            throw;
        }
    }

    private bool VerifyPassword(string password, StoredCredential cred)
    {
        var salt = Convert.FromBase64String(cred.SaltBase64);
        var expected = Convert.FromBase64String(cred.HashBase64);
        var actual = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            cred.Iterations,
            HashAlgorithmName.SHA256,
            expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    private AuthResult? CheckLockout(string key, DateTimeOffset now)
    {
        var tracker = _attempts.GetOrAdd(key, _ => new AttemptTracker());
        lock (tracker.LockObj)
        {
            if (tracker.LockedUntil.HasValue && tracker.LockedUntil.Value > now)
            {
                int retryAfter = Math.Max(1, (int)Math.Ceiling((tracker.LockedUntil.Value - now).TotalSeconds));
                return new AuthResult
                {
                    Success = false,
                    LockedOut = true,
                    RetryAfterSeconds = retryAfter,
                    Error = "Too many failed login attempts. Try again later."
                };
            }
            if (tracker.LockedUntil.HasValue && tracker.LockedUntil.Value <= now)
            {
                tracker.LockedUntil = null;
                tracker.Failures = 0;
                tracker.WindowStart = now;
            }
        }
        return null;
    }

    private AuthResult RecordFailure(string key, DateTimeOffset now, string defaultMessage)
    {
        var tracker = _attempts.GetOrAdd(key, _ => new AttemptTracker());
        lock (tracker.LockObj)
        {
            if (now - tracker.WindowStart > FailureWindow)
            {
                tracker.WindowStart = now;
                tracker.Failures = 0;
            }
            tracker.Failures++;
            if (tracker.Failures >= MaxFailures)
            {
                tracker.LockedUntil = now.Add(LockoutDuration);
                return new AuthResult
                {
                    Success = false,
                    LockedOut = true,
                    RetryAfterSeconds = (int)LockoutDuration.TotalSeconds,
                    Error = "Too many failed login attempts. Account temporarily locked."
                };
            }
        }
        return new AuthResult { Success = false, Error = defaultMessage };
    }

    private void ResetFailures(string key)
    {
        if (_attempts.TryGetValue(key, out var tracker))
        {
            lock (tracker.LockObj)
            {
                tracker.Failures = 0;
                tracker.LockedUntil = null;
            }
        }
    }

    private bool VerifySecondFactorLocked(StoredCredential cred, string codeOrRecovery)
    {
        if (TotpService.VerifyCode(cred.TotpSecretBase32, codeOrRecovery, cred.LastUsedTotpStep, out long matchedStep))
        {
            cred.LastUsedTotpStep = matchedStep;
            SaveCredential(cred);
            return true;
        }

        for (int i = 0; i < cred.RecoveryCodeHashes.Count; i++)
        {
            if (VerifyRecoveryCode(codeOrRecovery, cred.RecoveryCodeHashes[i]))
            {
                cred.RecoveryCodeHashes.RemoveAt(i);
                SaveCredential(cred);
                return true;
            }
        }
        return false;
    }

    public AuthResult Login(string username, string password, string clientIp, string? totpCode = null)
    {
        string key = $"{clientIp}:{username.Trim().ToLowerInvariant()}";
        var now = DateTimeOffset.UtcNow;
        var lockCheck = CheckLockout(key, now);
        if (lockCheck != null) return lockCheck;

        StoredCredential? currentCred;
        lock (_fileLock)
        {
            currentCred = _credential;
        }
        if (currentCred == null)
        {
            return new AuthResult
            {
                Success = false,
                Error = "Operator account is not initialized. Complete initial setup first."
            };
        }

        bool usernameMatches = string.Equals(username.Trim(), currentCred.Username, StringComparison.Ordinal);
        bool passMatches = VerifyPassword(password, currentCred);
        if (!usernameMatches || !passMatches)
        {
            return RecordFailure(key, now, "Invalid username or password.");
        }

        if (currentCred.TotpEnabled)
        {
            if (string.IsNullOrWhiteSpace(totpCode))
            {
                return new AuthResult
                {
                    Success = false,
                    RequiresTwoFactor = true,
                    Error = "Two-factor authentication code required."
                };
            }

            bool ok2fa;
            lock (_fileLock)
            {
                if (_credential == null || !_credential.TotpEnabled)
                {
                    ok2fa = true;
                }
                else
                {
                    ok2fa = VerifySecondFactorLocked(_credential, totpCode);
                }
            }
            if (!ok2fa)
            {
                return RecordFailure(key, now, "Invalid or already-used 2FA / recovery code.");
            }
        }

        ResetFailures(key);
        return IssueSession(currentCred.Username);
    }

    public object BeginTotpEnrollment(string username)
    {
        lock (_fileLock)
        {
            if (_credential == null || !string.Equals(username, _credential.Username, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Operator account not initialized.");
            }
        }

        string secret = TotpService.GenerateSecretBase32();
        string uri = TotpService.BuildOtpAuthUri(username, secret);
        var recovery = TotpService.GenerateRecoveryCodes(8);
        _pendingEnrollments[username] = new PendingTotpSetup(secret, recovery, DateTimeOffset.UtcNow.AddMinutes(10));

        return new
        {
            secret_base32 = secret,
            otpauth_uri = uri,
            recovery_codes = recovery
        };
    }

    public bool ConfirmTotpEnrollment(string username, string code, out List<string> recoveryCodes, out string error)
    {
        recoveryCodes = new List<string>();
        if (!_pendingEnrollments.TryGetValue(username, out var pending) || pending.ExpiresAt < DateTimeOffset.UtcNow)
        {
            error = "No active 2FA enrollment session. Click 'Generate 2FA Secret' again.";
            return false;
        }

        if (!TotpService.VerifyCode(pending.SecretBase32, code, -1, out long matchedStep))
        {
            error = "Invalid 6-digit authenticator code.";
            return false;
        }

        lock (_fileLock)
        {
            if (_credential == null)
            {
                error = "Account not initialized.";
                return false;
            }
            _credential.TotpEnabled = true;
            _credential.TotpSecretBase32 = pending.SecretBase32;
            _credential.LastUsedTotpStep = matchedStep;
            _credential.RecoveryCodeHashes = pending.RecoveryCodes.Select(HashRecoveryCode).ToList();
            SaveCredential(_credential);
        }

        _pendingEnrollments.TryRemove(username, out _);
        recoveryCodes = pending.RecoveryCodes;
        error = "";
        return true;
    }

    public bool DisableTotp(string username, string currentPassword, string codeOrRecovery, out string error)
    {
        lock (_fileLock)
        {
            if (_credential == null || !string.Equals(username, _credential.Username, StringComparison.Ordinal))
            {
                error = "Account not initialized.";
                return false;
            }
            if (!_credential.TotpEnabled)
            {
                error = "2FA is already disabled.";
                return false;
            }
            if (!VerifyPassword(currentPassword, _credential))
            {
                error = "Current password is incorrect.";
                return false;
            }
            if (!VerifySecondFactorLocked(_credential, codeOrRecovery))
            {
                error = "Invalid 2FA or recovery code.";
                return false;
            }

            _credential.TotpEnabled = false;
            _credential.TotpSecretBase32 = "";
            _credential.LastUsedTotpStep = -1;
            _credential.RecoveryCodeHashes.Clear();
            SaveCredential(_credential);
            error = "";
            return true;
        }
    }

    public (string ClientId, string ClientSecret, string AllowedEmail, bool Require2fa, bool Configured) GetGoogleConfig()
    {
        lock (_fileLock)
        {
            return (
                _credential?.GoogleClientId ?? "",
                _credential?.GoogleClientSecret ?? "",
                _credential?.AllowedGoogleEmail ?? "",
                _credential?.Require2faOnGoogleLogin ?? true,
                IsGoogleConfiguredLocked(_credential)
            );
        }
    }

    public bool SaveGoogleConfig(string clientId, string? clientSecret, string allowedEmail, bool require2fa, out string error)
    {
        var cid = (clientId ?? "").Trim();
        var email = (allowedEmail ?? "").Trim();
        if (string.IsNullOrEmpty(cid) || cid.Length > 256)
        {
            error = "Valid Google OAuth Client ID is required.";
            return false;
        }
        if (string.IsNullOrEmpty(email) || !email.Contains('@') || email.Length > 254)
        {
            error = "Valid allowed Google email address is required.";
            return false;
        }

        lock (_fileLock)
        {
            if (_credential == null)
            {
                error = "Operator account must be initialized first.";
                return false;
            }
            _credential.GoogleClientId = cid;
            if (clientSecret != null)
            {
                _credential.GoogleClientSecret = clientSecret.Trim();
            }
            _credential.AllowedGoogleEmail = email;
            _credential.Require2faOnGoogleLogin = require2fa;
            SaveCredential(_credential);
            error = "";
            return true;
        }
    }

    public void DisableGoogleConfig()
    {
        lock (_fileLock)
        {
            if (_credential == null) return;
            _credential.GoogleClientId = "";
            _credential.GoogleClientSecret = "";
            _credential.AllowedGoogleEmail = "";
            SaveCredential(_credential);
        }
    }

    public AuthResult CompleteGoogleIdentity(string verifiedEmail, string clientIp)
    {
        StoredCredential? cred;
        lock (_fileLock)
        {
            cred = _credential;
        }
        if (cred == null || !IsGoogleConfiguredLocked(cred))
        {
            return new AuthResult { Success = false, Error = "Google Sign-In is not configured." };
        }
        if (!string.Equals(verifiedEmail.Trim(), cred.AllowedGoogleEmail.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return new AuthResult { Success = false, Error = "Google account email is not authorized for this host." };
        }

        if (cred.TotpEnabled && cred.Require2faOnGoogleLogin)
        {
            string ticket = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            _pendingGoogle2fa[ticket] = new PendingGoogle2fa(cred.Username, verifiedEmail, DateTimeOffset.UtcNow.AddSeconds(120));
            return new AuthResult
            {
                Success = false,
                RequiresTwoFactor = true,
                PendingTicket = ticket,
                Username = cred.Username,
                Error = "Google identity verified. Enter your 2FA code to unlock."
            };
        }

        return IssueSession(cred.Username);
    }

    public AuthResult CompleteGoogleTwoFactor(string ticket, string totpCode, string clientIp)
    {
        if (string.IsNullOrWhiteSpace(ticket) || !_pendingGoogle2fa.TryGetValue(ticket, out var pending))
        {
            return new AuthResult { Success = false, Error = "Google 2FA verification ticket is invalid or expired." };
        }
        if (pending.ExpiresAt < DateTimeOffset.UtcNow)
        {
            _pendingGoogle2fa.TryRemove(ticket, out _);
            return new AuthResult { Success = false, Error = "Google 2FA verification ticket expired." };
        }

        string key = $"{clientIp}:google2fa:{pending.Username.ToLowerInvariant()}";
        var now = DateTimeOffset.UtcNow;
        var lockCheck = CheckLockout(key, now);
        if (lockCheck != null) return lockCheck;

        bool ok;
        lock (_fileLock)
        {
            ok = _credential != null && VerifySecondFactorLocked(_credential, totpCode);
        }
        if (!ok)
        {
            return RecordFailure(key, now, "Invalid or already-used 2FA / recovery code.");
        }

        _pendingGoogle2fa.TryRemove(ticket, out _);
        ResetFailures(key);
        return IssueSession(pending.Username);
    }

    public SessionInfo? ValidateSession(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }
        if (!_sessions.TryGetValue(sessionId, out var session))
        {
            return null;
        }
        var now = DateTimeOffset.UtcNow;
        if (now - session.CreatedAt > AbsoluteTimeout || now - session.LastSeenAt > IdleTimeout)
        {
            _sessions.TryRemove(sessionId, out _);
            return null;
        }
        session.LastSeenAt = now;
        return session;
    }

    public static bool ValidateCsrf(SessionInfo session, string? providedToken)
    {
        if (string.IsNullOrEmpty(providedToken))
        {
            return false;
        }
        var expected = Encoding.UTF8.GetBytes(session.CsrfToken);
        var actual = Encoding.UTF8.GetBytes(providedToken);
        if (expected.Length != actual.Length)
        {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    public void Logout(string? sessionId)
    {
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            _sessions.TryRemove(sessionId, out _);
        }
    }

    public bool ChangePassword(string username, string currentPassword, string newPassword, out string error)
    {
        if (newPassword.Length < 10)
        {
            error = "New password must be at least 10 characters.";
            return false;
        }
        lock (_fileLock)
        {
            if (_credential == null)
            {
                error = "Account not initialized.";
                return false;
            }
            if (!string.Equals(username, _credential.Username, StringComparison.Ordinal) ||
                !VerifyPassword(currentPassword, _credential))
            {
                error = "Current password is incorrect.";
                return false;
            }
            var updated = CreateCredential(_credential.Username, newPassword);
            updated.TotpEnabled = _credential.TotpEnabled;
            updated.TotpSecretBase32 = _credential.TotpSecretBase32;
            updated.LastUsedTotpStep = _credential.LastUsedTotpStep;
            updated.RecoveryCodeHashes = _credential.RecoveryCodeHashes;
            updated.GoogleClientId = _credential.GoogleClientId;
            updated.GoogleClientSecret = _credential.GoogleClientSecret;
            updated.AllowedGoogleEmail = _credential.AllowedGoogleEmail;
            updated.Require2faOnGoogleLogin = _credential.Require2faOnGoogleLogin;
            SaveCredential(updated);
            _credential = updated;
            error = "";
            return true;
        }
    }

    private void PruneExpiredSessions()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _sessions)
        {
            if (now - kv.Value.CreatedAt > AbsoluteTimeout || now - kv.Value.LastSeenAt > IdleTimeout)
            {
                _sessions.TryRemove(kv.Key, out _);
            }
        }
    }
}
