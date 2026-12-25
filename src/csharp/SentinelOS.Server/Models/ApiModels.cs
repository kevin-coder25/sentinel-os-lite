using System.Text.Json.Serialization;

namespace SentinelOS.Server.Models;

public sealed record LoginRequest(string Username, string Password, string? TotpCode = null);

public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);

public sealed record TotpCodeRequest(string Code);

public sealed record TotpDisableRequest(string CurrentPassword, string Code);

public sealed record GoogleConfigRequest(
    string ClientId,
    string? ClientSecret,
    string AllowedEmail,
    bool Require2faOnGoogle = true);

public sealed record GoogleComplete2faRequest(string Ticket, string Code);

public sealed record FimWatchRequest(string Path);

public sealed record AlertStatusRequest(string Status);

public sealed record LabRunRequest(string Scenario);

public sealed class AuthResult
{
    public bool Success { get; init; }
    public bool RequiresTwoFactor { get; init; }
    public bool LockedOut { get; init; }
    public int RetryAfterSeconds { get; init; }
    public string? Error { get; init; }
    public string? SessionId { get; init; }
    public string? CsrfToken { get; init; }
    public string? Username { get; init; }
    public string? PendingTicket { get; init; }
}

public sealed class SessionInfo
{
    public required string SessionId { get; init; }
    public required string CsrfToken { get; init; }
    public required string Username { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset LastSeenAt { get; set; }
}

public sealed class TelemetryTickSummary
{
    [JsonPropertyName("timestamp_epoch_ms")]
    public long TimestampEpochMs { get; init; }

    [JsonPropertyName("total_cpu_percent")]
    public double TotalCpuPercent { get; init; }

    [JsonPropertyName("mem_used_percent")]
    public double MemUsedPercent { get; init; }

    [JsonPropertyName("mem_used_kb")]
    public long MemUsedKb { get; init; }

    [JsonPropertyName("mem_total_kb")]
    public long MemTotalKb { get; init; }

    [JsonPropertyName("mem_used_gb")]
    public double MemUsedGb { get; init; }

    [JsonPropertyName("mem_total_gb")]
    public double MemTotalGb { get; init; }

    [JsonPropertyName("disk_used_percent")]
    public double DiskUsedPercent { get; init; }

    [JsonPropertyName("disk_used_gb")]
    public double DiskUsedGb { get; init; }

    [JsonPropertyName("disk_total_gb")]
    public double DiskTotalGb { get; init; }

    [JsonPropertyName("disk_avail_gb")]
    public double DiskAvailGb { get; init; }

    [JsonPropertyName("disk_read_kbps")]
    public double DiskReadKbps { get; init; }

    [JsonPropertyName("disk_write_kbps")]
    public double DiskWriteKbps { get; init; }

    [JsonPropertyName("disk_primary_mount")]
    public string DiskPrimaryMount { get; init; } = "/";

    [JsonPropertyName("gpu_usage_percent")]
    public double GpuUsagePercent { get; init; }

    [JsonPropertyName("net_rx_kbps")]
    public double NetRxKbps { get; init; }

    [JsonPropertyName("net_tx_kbps")]
    public double NetTxKbps { get; init; }

    [JsonPropertyName("process_count")]
    public int ProcessCount { get; init; }

    [JsonPropertyName("zombie_count")]
    public int ZombieCount { get; init; }

    [JsonPropertyName("open_alerts")]
    public int OpenAlerts { get; init; }

    [JsonPropertyName("fim_watch_count")]
    public int FimWatchCount { get; init; }
}
