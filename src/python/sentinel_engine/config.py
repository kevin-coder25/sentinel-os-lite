"""Hardened configuration and strict path validation helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_PREFIXES = ("/proc", "/sys", "/dev")


@dataclass(frozen=True)
class SentinelConfig:
    data_dir: Path
    db_path: Path
    ipc_socket_path: Path
    lab_sandbox_dir: Path
    cpu_threshold_percent: float = 85.0
    mem_threshold_mb: float = 1024.0
    alert_cooldown_seconds: int = 30


def load_config(data_dir_override: str | None = None) -> SentinelConfig:
    raw_dir = data_dir_override or os.environ.get("SENTINEL_DATA_DIR")
    if raw_dir:
        data_dir = Path(raw_dir).expanduser().resolve()
    else:
        data_dir = (Path.home() / ".local" / "share" / "sentinel-os-lite").resolve()

    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)

    lab_dir = data_dir / "lab_sandbox"
    lab_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(lab_dir, 0o700)

    return SentinelConfig(
        data_dir=data_dir,
        db_path=data_dir / "sentinel.db",
        ipc_socket_path=data_dir / "sentinel_ipc.sock",
        lab_sandbox_dir=lab_dir,
        cpu_threshold_percent=float(os.environ.get("SENTINEL_CPU_THRESHOLD", "85.0")),
        mem_threshold_mb=float(os.environ.get("SENTINEL_MEM_THRESHOLD_MB", "1024.0")),
        alert_cooldown_seconds=int(os.environ.get("SENTINEL_ALERT_COOLDOWN", "30")),
    )


def sanitize_log_text(value: str, max_len: int = 256) -> str:
    """Prevent log injection by stripping CR/LF and control characters."""
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) > 127) else " " for ch in str(value))
    return cleaned[:max_len]


def validate_monitored_path(raw_path: str) -> str:
    """Canonicalize and validate a file path for FIM monitoring (OWASP A01/A10)."""
    if not isinstance(raw_path, str):
        raise ValueError("Path must be a string")
    stripped = raw_path.strip()
    if not stripped or "\x00" in stripped:
        raise ValueError("Invalid path: empty or contains null byte")
    if len(stripped) > 4096:
        raise ValueError("Path exceeds maximum length")
    if ".." in Path(stripped).parts:
        raise ValueError("Path traversal segments ('..') are not allowed")

    resolved = os.path.realpath(os.path.expanduser(stripped))
    if not os.path.isabs(resolved):
        raise ValueError("Resolved path must be absolute")

    for forbidden in FORBIDDEN_PREFIXES:
        if resolved == forbidden or resolved.startswith(forbidden + "/"):
            raise ValueError(f"Monitoring pseudo-filesystem path '{forbidden}' is forbidden")

    return resolved


def validate_sandbox_path(raw_path: str, sandbox_dir: Path) -> str:
    """Ensure path resolves strictly inside the isolated lab sandbox directory."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid sandbox path")
    sandbox_real = os.path.realpath(sandbox_dir)
    candidate = os.path.realpath(os.path.join(sandbox_real, raw_path))
    if candidate != sandbox_real and not candidate.startswith(sandbox_real + os.sep):
        raise ValueError("Path escapes lab sandbox")
    return candidate
