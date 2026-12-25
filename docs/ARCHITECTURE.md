# SentinelOS Lite — System Architecture

## 1. Overview
SentinelOS Lite is a **standalone, portless native Linux desktop application** (with an optional `--web-mode` and `--cli` mode) built across **C++20**, **C# (.NET 10)**, and **Python 3 (PyQt6)**.

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Linux Kernel (/proc, sys/inotify.h, POSIX syscalls)                     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Direct POSIX /proc reads + inotify_init1
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Layer 1: C++20 Native Core (libsentinel_core.so / sentinel-core-cli)    │
│  • Process Monitor (/proc/[pid]/stat, status, cmdline, exe, sched)      │
│  • Zombie Detector (state == 'Z' + parent PID/comm resolution)          │
│  • FIM Engine (OpenSSL EVP SHA-256 + real-time inotify event queue)     │
│  • Syscall Demo (getpid, getppid, getuid, uname, sysinfo, stat, openat) │
└───────────────┬───────────────────────────────────┬─────────────────────┘
                │ P/Invoke (extern "C" ABI)         │ ctypes (CLI / Lab)
                ▼                                   ▼
┌─────────────────────────────────┐   ┌───────────────────────────────────┐
│ Layer 3: C# (.NET 10) Engine    │   │ Layer 2: Python 3 Detection Core  │
│  • Portless DesktopIpcServer    │   │  • 7 Security Detection Rules     │
│    (0600 Unix sock, 0 TCP ports)│◄──┤  • SQLite WAL Forensics Store     │
│  • PBKDF2-SHA256 Auth + Lockout │   │  • SHA-256 Hash-Chained Audit Log │
│  • 1s Collector + Optional Web  │   │  • OWASP-Safe CSV/JSON Exporter   │
└───────────────▲─────────────────┘   │  • 6 Sandboxed OS Lab Scenarios   │
                │                     └─────────────────▲─────────────────┘
                │  0600 Unix Domain Socket              │ 0600 Unix Socket
                │  (sentinel_desktop.sock, SO_PEERCRED) │ (sentinel_ipc.sock)
                ▼                                       └─────────────────
┌─────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Standalone PyQt6 Native Desktop Console (desktop_app.py)       │
│  • First-run PBKDF2 password setup / operator unlock dialog             │
│  • Live 1 Hz QPainter CPU/RAM charts, KPI cards, Flat & Tree Processes  │
│  • Zombie Monitor, native File Picker FIM, Alert Triage & CSV/JSON Save │
│  • Controlled OS Lab Runner, C++ Syscall Demo & Audit Hash Verifier     │
└─────────────────────────────────────────────────────────────────────────┘
```

## 2. IPC & Concurrency Model
- **Native Telemetry (C# -> C++):** In-process P/Invoke calls through `sentinel_c_api.h` (`libsentinel_core.so`). C++ protects internal jiffy caches with `std::shared_mutex` and bounded `inotify` queues (max 2048 events, max 256 watches) with `std::mutex`.
- **Detection & Persistence (C# -> Python):** Length-prefixed (4-byte big-endian, max 1 MiB) UTF-8 JSON-RPC over `sentinel_ipc.sock` (mode `0600`). Python validates `SO_PEERCRED` on every accepted connection so only the owning OS UID can communicate.
- **Desktop GUI Transport (PyQt6 -> C#):** Length-prefixed (4-byte big-endian, max 2 MiB) UTF-8 JSON-RPC over `sentinel_desktop.sock` (mode `0600`, `SO_PEERCRED` UID verified via `GetRawSocketOption`), **opening zero TCP/HTTP ports** in default desktop mode.

## 3. Documented Scope & Limitations
Consistent with the project proposal (`Sentinel OS.pdf`):
- Process monitoring polls `/proc` every 1 second; ultra-short-lived processes (<1s) that start and exit between ticks can be missed without kernel eBPF/auditd hooks.
- File integrity monitoring uses real-time `inotify` for watched files/directories plus periodic SHA-256 verification; it detects tampering and deletions in user-space rather than blocking writes in kernel space (not a kernel-level EDR/AV).
- Optional `--web-mode` binds strictly to `127.0.0.1` and is disabled by default so the standalone desktop application exposes zero network sockets.
