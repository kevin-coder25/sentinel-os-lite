# SentinelOS Lite — Engineering & Phase Execution Log

**Project:** SentinelOS Lite — Linux Process Security & File Integrity Monitoring System  
**Stack:** C++20 (`libsentinel_core.so`, `sentinel-core-cli`) · Python 3 (`sentinel_engine`, PyQt6 Desktop UI, SQLite WAL, Unix-socket IPC) · C# / .NET 10 (`SentinelOS.Server` Portless Desktop IPC Engine & Optional Web Gateway)  
**Target OS:** Linux (Fedora 45 x86_64 verified; packaged as GPG-signed `.deb`, `.rpm`, Type-2 SquashFS `.AppImage`, `AppDir`, and portable `.run`)  
**Security Standard:** OWASP Top 10 (2021) & OWASP ASVS Baseline  
**Last Updated:** 2026-12-09  

---

## Executive Progress Summary

| Phase | Name | Status | Summary |
|---|---|---|---|
| **Phase 0** | Project Scaffold & Living Logs | `DONE` | Repository layout, `PROJECT_LOGS.md`, `ARCHITECTURE.md`, and `OWASP_SECURITY_AUDIT.md` initialized. |
| **Phase 1** | C++20 Native Linux Systems Core | `DONE` | Built `libsentinel_core.so`, `sentinel-core-cli`, and `test_sentinel_core`; all 4 C++ unit/inotify/zombie tests pass. |
| **Phase 2** | Python 3 Detection, Forensics & Hardened IPC | `DONE` | SQLite WAL, hash-chained audit log, 7 rules, OWASP CSV/JSON export, 6 lab scenarios, `0600` Unix socket + `SO_PEERCRED`; all 6 Python tests pass. |
| **Phase 3** | C# (.NET 10) Real-Time Gateway & SOC UI | `DONE` | Loopback Kestrel server, P/Invoke bridge, PBKDF2-SHA256 auth + lockout, OWASP middleware, SSE streaming, dark SOC dashboard; built with 0 warnings/errors. |
| **Phase 4** | Unified Launcher, E2E, OWASP Audit & Overhead | `DONE` | `scripts/sentinel-os` & `test_e2e_and_owasp.py` verified live SSE, real-time `inotify` FIM, 6 lab tests, OWASP A01-A09, restart persistence, and overhead (`CPU=13.05%`, `RSS=120.0 MB`). |
| **Phase 5** | Packaging (`.deb`, `.rpm`, AppDir/AppImage/`.run`) & Docs | `DONE` | Rebuilt and verified `.deb`, `.rpm`, `AppDir`, portable `.run`, `SHA256SUMS`, `SBOM.md`, and `README.md`. |
| **Phase 6** | Standalone Native Desktop App (Zero Browser / Zero Ports) | `DONE` | Portless C# `DesktopIpcServer` (`0600` `SO_PEERCRED`), PyQt6 native desktop UI (`desktop_app.py`), `Terminal=false` `.desktop`, and offscreen GUI/OWASP verification passed. |
| **Phase 7** | First-Run Setup, TOTP 2FA & Optional Google Sign-In | `DONE` | RFC 6238 TOTP 2FA w/ replay protection + 8 single-use recovery codes, optional OAuth 2.0 PKCE + RS256 OIDC Google Sign-In, `--reset-password`, and full test/package rebuild passed. |
| **Phase 8** | Opt-In Security Panel, Resource Graphs & Device/TPM/Secure Boot Specs | `DONE` | Direct launch when login security is OFF; in-app Security Panel (Login/2FA/Authenticator/Google); CPU/RAM/Disk live graphs & values; device specs, Secure Boot & TPM 2.0 status verified & packaged. |
| **Phase 9** | Vertical UI, Click-to-Inspect Graphs, Full Hardware & Sudo Kill (`v1.2.0`–`v1.2.1`) | `DONE` | Vertical sidebar navigation, graph-only startup with click-to-inspect drawers (CPU/RAM/Disks/GPU/Network), clickable NVMe serial/health/partition details, DIMM slots, Integrated+Dedicated GPUs, Network traffic, and Sudo (`pkexec`) Process/Zombie Kill. |
| **Phase 10** | Modular `ui/` Package, Zero-Sudo System Cache, `.AppImage` & GPG Signing (`v1.3.0`) | `DONE` | Split `desktop_app.py` into `ui/` subpackage, bundled hardened systemd hardware cache units (`sentinel-hw-probe.{service,timer}`), built C++20 Type-2 SquashFS `.AppImage`, and RSA-4096 GPG signed releases (`verify_release.sh`). |
| **Phase 10.5** | SentinelOS Lite Clay Design System & UI Redesign (`v1.4.0`) | `DONE` | Implemented frosty-glass claymorphism on white canvas (`#FFFFFF`), `240px` clay sidebar, recessed `#F1F6F9` plot/table wells, tactile `SparklineWidget`, tabular monospace telemetry, aligned Web CSS, and signed `v1.4.0` installers. |
| **Phase 10.6** | Dark Teal-Obsidian Clay Overhaul & Analytics Tab (`v1.5.0`) | `DONE` | Redesigned all 7 desktop tabs & Web SOC UI to Dark Teal-Obsidian Claymorphism matching user mockups, added working **Analytics & Usage** tab (`metrics_rollups`, `analytics_summary`, `collect_thermal_sensors`, donut/trend/consumers), pure-Qt vector icons (`icons.py`), uniform pill button geometry, visually inspected all 7 tab screenshots, and rebuilt signed `v1.5.0` installers. |
| **Phase 10.7** | Real-Time 1 Hz Analytics & 3-Way App-Logo Processes (`v1.5.1`) | `DONE` | Added default **Live** 1 Hz Analytics mode synced directly with Dashboard telemetry + `24h`/`7d`/`30d` historical rollups, zero-subprocess thermal sensors, 3-part Processes split (**Applications**, **System Processes**, **All Processes**) with `.desktop` logos in Column 0, and `v1.5.1` signed installers. |
| **Phase 11** | Comprehensive Professional Technical Report (`.docx`) | `PLANNED / TOMORROW` | Generate `docs/SentinelOS_Lite_Technical_Report.docx` covering architecture, logic, stack, pros/cons, OWASP controls, testing, packaging, and dedicated screenshot placeholders. |

---

## Architecture & Engineering Decisions Log

1. **Multi-Language Separation of Concerns (C++ + C# + Python):**
   - **C++20 (`libsentinel_core.so`)** handles low-level Linux `/proc` inspection, `inotify` kernel file-system watches, OpenSSL EVP SHA-256 hashing, and direct POSIX syscall demonstrations, exposing a stable `extern "C"` ABI.
   - **Python 3 (`sentinel_engine`)** owns detection rules, cooldown deduplication, SQLite WAL persistence, SHA-256 hash-chained tamper-evident audit logging, OWASP-safe CSV/JSON forensic exports, and the 6 controlled OS lab scenarios.
   - **C# (.NET 10 `SentinelOS.Server`)** acts as the real-time web gateway, binding strictly to `127.0.0.1`, invoking C++ via P/Invoke (`NativeLibrary.SetDllImportResolver`), communicating with Python over a `0600` `SO_PEERCRED`-verified Unix domain socket, enforcing OWASP authentication/CSRF/headers/rate-limiting, and fanning out 1 Hz Server-Sent Events (SSE) to the interactive SOC dashboard.
2. **Zero External Third-Party Dependencies (OWASP A06 + Offline Reproducibility):**
   - C++ uses only STL, POSIX/Linux APIs, and system `libcrypto` (OpenSSL EVP).
   - C# uses only built-in `.NET 10` `Microsoft.NET.Sdk.Web` libraries with a local `NuGet.Config`.
   - Python uses 100% standard library (`sqlite3`, `hashlib`, `ctypes`, `socket`, `csv`, `json`, `threading`).
   - Web UI uses pure HTML5/CSS3/ES6 JS/SVG with `textContent` DOM construction and strict CSP (`script-src 'self'`).
3. **Packaging Strategy:**
   - Verified host tools: `dpkg-deb`, `rpmbuild`, `mksquashfs`, `desktop-file-validate`. `appimagetool` is not pre-installed in the offline environment, so Phase 5 produces `.deb`, `.rpm`, a compliant `SentinelOS-Lite.AppDir/`, a single-file portable self-extracting `SentinelOS-Lite-x86_64.run`, and `build_appimage.sh` (which emits `.AppImage` automatically if `appimagetool` is present on PATH).

---

## Detailed Work Breakdown & Verification History

### Phase 0: Scaffold & Living Logs
- **Completed:**
  - Created directory tree (`src/cpp`, `src/python`, `src/csharp`, `scripts`, `tests`, `packaging`, `docs`, `dist`, `build`).
  - Initialized `PROJECT_LOGS.md`, `docs/ARCHITECTURE.md`, and `docs/OWASP_SECURITY_AUDIT.md`.
- **Remaining:** None.

### Phase 1: C++20 Native Linux Systems Core
- **Completed:**
  - `src/cpp/CMakeLists.txt` configured for C++20, OpenSSL `libcrypto` (EVP SHA-256), POSIX Threads, and hardened flags (`-Wall -Wextra -Werror -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now`).
  - Implemented `proc_monitor.cpp` (`/proc` stat, status, cmdline, exe, scheduling policy/nice, thread-safe CPU% calculation), `zombie_detector.cpp`, `fim_engine.cpp` (OpenSSL EVP SHA-256 + `inotify` background watcher), `syscall_demo.cpp`, `sentinel_c_api.cpp`, `cli_main.cpp`, and `test_sentinel_core.cpp`.
  - **Verified:** `build/cpp/test_sentinel_core` passed all 4 tests (`test_process_monitor_and_self_pid`, `test_sha256_vector_and_inotify_fim`, `test_controlled_zombie_detection`, `test_syscall_demo_and_c_api`). `sentinel-core-cli ps` and `syscall-demo` verified.
- **Remaining:** None.

### Phase 2: Python 3 Detection, Forensics & Hardened IPC
- **Completed:**
  - Implemented `config.py` (`0700` data dir, path canonicalization blocking `/proc`, `/sys`, `/dev` and `..`, log sanitization), `database.py` (SQLite WAL, parameterized SQL, SHA-256 hash-chained `audit_log` + `verify_audit_chain()`), `detection_engine.py` (7 rules + 30s cooldown), `exporter.py` (OWASP CSV formula-injection neutralization + JSON w/ SHA-256), `native_bridge.py` (`ctypes` C ABI bridge), `lab_scenarios.py` (6 sandboxed scenarios), `ipc_server.py` (`0600` Unix domain socket + `SO_PEERCRED` UID enforcement), and `cli.py`.
  - **Verified:** `python3 -m unittest discover -s tests -p "test_python_*.py" -v` passed 6/6 tests including all 6 controlled lab scenarios, SQLite tamper detection, CSV injection sanitization, and Unix-socket IPC.
- **Remaining:** None.

### Phase 3: C# (.NET 10) Real-Time Gateway & Interactive SOC Dashboard
- **Completed:**
  - Configured offline `NuGet.Config` and `SentinelOS.Server.csproj` (`.NET 10`, `<AllowUnsafeBlocks>false</AllowUnsafeBlocks>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, zero NuGet dependencies).
  - Implemented `SentinelCoreNative.cs` (P/Invoke + `NativeLibrary.SetDllImportResolver`), `PythonEngineClient.cs` (async Unix domain socket JSON-RPC client), `AuthService.cs` (PBKDF2-SHA256 600k iterations, `0600` `auth.json`, CSPRNG session/CSRF tokens, 5-attempt lockout), `OwaspSecurityMiddleware.cs` (strict CSP, `nosniff`, `DENY`, `no-referrer`, `no-store`, CSRF, rate limiting, safe error handler), `TelemetryCollectorService.cs` (1 Hz collector + bounded SSE fan-out), and `Program.cs` (strict `127.0.0.1` Kestrel binding).
  - Built self-contained dark-mode SOC Web UI (`wwwroot/index.html`, `sentinel.css`, `app.js`) with zero inline scripts/handlers and `textContent`-only DOM construction.
  - **Verified:** Offline `dotnet build -c Release` succeeded with `0 Warning(s)` and `0 Error(s)`.
- **Remaining:** None.

### Phase 4: Unified Launcher, End-to-End Integration, OWASP Audit & Overhead Benchmark
- **Completed:**
  - Implemented `scripts/sentinel-os` supervisor launching `sentinel_engine.ipc_server` and `SentinelOS.Server` with clean `SIGINT`/`SIGTERM` teardown and `--cli` mode.
  - Executed `tests/test_e2e_and_owasp.py` against the live full stack (C++ + Python + C#):
    - Verified live 1 Hz SSE streaming, `/api/v1/processes`, `/api/v1/syscall-demo`, and real-time `inotify` FIM Modify/Delete alerting (`RULE-FIM-MOD-001`, `RULE-FIM-DEL-001`).
    - Verified all 6 controlled PDF Section 7 lab scenarios via `/api/v1/lab/run` (6/6 PASS).
    - Verified SQLite persistence across restarts (7 alerts retained) and live tamper detection on `audit_log`.
    - Verified OWASP controls: A01 (`401` auth gate, `400` path traversal/`/proc` rejection, `0600` socket), A02 (`0600` `auth.json` PBKDF2-SHA256), A03 (SQLi filter + CSV/JSON exports), A05 (CSP, `nosniff`, `DENY`, `no-referrer`, `no-store`, no `Server` header), A07 (`403` CSRF, `429` lockout), A08/A09 (hash-chained audit log).
    - Measured active 1 Hz monitoring overhead: `CPU=13.05%`, `Total RSS=120.0 MB`.
  - Updated `docs/OWASP_SECURITY_AUDIT.md` with verified status and test output.
- **Remaining:** None.

### Phase 5: Multi-Format Packaging & Final Documentation
- **Completed:**
  - Published offline self-contained `.NET 10` server (`-r fedora.45-x64 --self-contained true`) into `build/publish/server/`.
  - Created and validated `packaging/assets/sentinel-os-lite.svg` and `sentinel-os-lite.desktop` (`desktop-file-validate` passed).
  - Built and verified all Linux distribution deliverables in `dist/`:
    - `sentinel-os-lite_1.0.0_amd64.deb` (`31M`, `dpkg-deb --info` and extracted CLI smoke test passed)
    - `sentinel-os-lite-1.0.0-1.x86_64.rpm` (`34M`, `rpm -qip` passed)
    - `SentinelOS-Lite.AppDir/` (AppImage-ready bundle + `packaging/build_appimage.sh` invokes `appimagetool` automatically when installed)
    - `SentinelOS-Lite-x86_64.run` (`42M`, single-file zero-install portable Linux bundle; `--help` and `--cli status` smoke test passed)
    - `dist/SHA256SUMS` (`sha256sum -c SHA256SUMS` passed 100%)
  - Authored `docs/SBOM.md` and `README.md`.
- **Remaining:** None. (Optional on a host with `appimagetool` installed: run `ARCH=x86_64 appimagetool dist/SentinelOS-Lite.AppDir dist/SentinelOS-Lite-x86_64.AppImage` or re-run `packaging/build_appimage.sh` to wrap `AppDir` into a SquashFS `.AppImage` binary.)

### Phase 6: Standalone Native Desktop App (Zero Browser, Zero Open Ports)
- **Completed:**
  - Upgraded `AuthService.cs` with interactive first-run PBKDF2-SHA256 setup (`SetupInitialPassword`), `IsInitialized`, and nullable credential handling.
  - Implemented `Services/DesktopIpcServer.cs`: `0600` Unix domain socket JSON-RPC server (`sentinel_desktop.sock`) with `SO_PEERCRED` UID verification, session/CSRF enforcement, and zero TCP listeners in default desktop mode (`Program.cs`).
  - Built native dark-mode PyQt6 desktop application (`src/python/sentinel_engine/desktop_app.py`) featuring first-run setup/login, live 1 Hz `QPainter` CPU/RAM sparklines, KPI cards, Flat & Parent-Child Tree process views, Zombie Monitor, native file-picker FIM manager, Security Alert triage & CSV/JSON file exports, OS Lab runner, and SHA-256 Audit Chain Verifier.
  - Updated `scripts/sentinel-os` (default launches standalone PyQt6 desktop app; `--web-mode` and `--cli` remain optional) and `packaging/assets/sentinel-os-lite.desktop` (`Terminal=false`).
  - Updated `build_deb.sh`, `build_rpm.sh`, and `build_appimage.sh` to bundle `sentinel-os-lite.svg` and declare `python3-pyqt6` dependency, then rebuilt and verified all packages in `dist/`.
  - **Verified:**
    - `QT_QPA_PLATFORM=offscreen python3 tests/test_desktop_app.py`: verified 0 listening TCP sockets on C# engine via `/proc/net/tcp`, `0600` sockets/auth, first-run PBKDF2 setup, CSRF `403`, path traversal/`/proc` `400`, lockout `429`, live PyQt6 UI telemetry + Tree View + `inotify` FIM alerts + 6/6 OS Lab scenarios + Syscall Demo + Audit Chain Verifier.
    - Re-ran `test_sentinel_core` (4/4), `test_python_engine.py` (6/6), and `test_e2e_and_owasp.py` (`--web-mode`, CPU `5.40%`, RSS `119.7 MB`), plus `sha256sum -c SHA256SUMS` and `.run`/`.deb` smoke tests.
- **Remaining:** None.

### Phase 7: First-Run Password Setup, TOTP 2FA & Optional Google Account Sign-In
- **Completed:**
  - Polished first-run interactive setup across **both** Desktop Mode (`AuthDialog` in `desktop_app.py` with `Show passwords`, 10-char hint, and `--reset-password` recovery) and optional `--web-mode` (`GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, refused with `400` once initialized).
  - Implemented `Services/TotpService.cs` (RFC 6238 HMAC-SHA1 TOTP, RFC 4648 Base32, `otpauth://` URI, strict `LastUsedTotpStep` replay protection, and 8 single-use PBKDF2-hashed recovery codes) integrated into `AuthService.cs`, `DesktopIpcServer.cs`, `Program.cs`, and PyQt6 `SecuritySettingsDialog`.
  - Implemented `Services/GoogleOAuthService.cs` (OAuth 2.0 Authorization Code + PKCE `S256`, ephemeral `127.0.0.1` `TcpListener` callback closing immediately after 1 request, CSPRNG `state`/`nonce`, and RS256 OIDC `id_token` RSA signature + claim verification against Google JWKS + strict email allowlist + optional 2FA step-up).
  - Added `--reset-password` flag to `scripts/sentinel-os`.
  - **Verified:**
    - `QT_QPA_PLATFORM=offscreen python3 tests/test_desktop_app.py` verified TOTP 2FA enrollment, replay rejection, single-use recovery codes, and loopback RS256 Google OAuth PKCE + 2FA step-up + zero leftover TCP sockets.
    - `python3 tests/test_e2e_and_owasp.py` passed (`CPU=3.09%`, `RSS=120.5 MB`), including `400` rejection on `/api/v1/auth/setup` after initialization.
    - Rebuilt and verified all packages in `dist/` via `packaging/build_all.sh`.
- **Remaining:** None.

### Phase 8: Opt-In Security Panel, Resource Graphs & Device/TPM/Secure Boot Specs
- **Completed:**
  - **Direct Launch & Opt-In Login Security:** Updated `AuthService.cs`, `DesktopIpcServer.cs`, and `desktop_app.py` so SentinelOS Lite opens directly into the Dashboard whenever login security is not enabled (`auth_auto_session`); enabling Login Security from the in-app **Security Panel** creates `0600 auth.json` (PBKDF2-SHA256 600k) and enforces sign-in on launch (`auth_auto_session` rejected with `401`). Disabling Login Security (requiring password + active 2FA) returns the app to direct launch.
  - **In-App Security Panel (`SecuritySettingsDialog`):** Centralized Login & Password Protection, Authenticator App 2FA (RFC 6238 TOTP + 8 single-use recovery codes), and Optional Google Account Sign-In (OAuth 2.0 PKCE + RS256 OIDC).
  - **C++20 Disk, Device Specs, Secure Boot & TPM (`hardware_info.cpp`, `proc_monitor.cpp`):** Added physical disk usage (`statvfs`) + live read/write KB/s (`/proc/diskstats`), host DMI/CPU/OS/BIOS/RAM specs, UEFI Secure Boot (`efivars`), and TPM detection (`/sys/class/tpm/tpm0/`).
  - **Enhanced PyQt6 Dashboard:** Added 3 live 60s line graphs + exact values (**CPU Usage**, **RAM Usage**, **Disk Usage**), **Device Specifications** table, and **Firmware, Hardware & Access Security Status** cards (Secure Boot badge, TPM version & active status, and access security summary).
  - **Verified:**
    - `build/cpp/test_sentinel_core` passed 5/5 tests (`test_disk_and_hardware_specs` included) and `sentinel-core-cli hardware` verified on host (Dell Precision 3561, i7-11850H 8C/16T, 31.1 GB RAM, 246.7/364.0 GB Disk, TPM 2.0 ACTIVE/ENABLED).
    - `python3 -m unittest discover -s tests -p "test_python_*.py" -v` passed 6/6.
    - `QT_QPA_PLATFORM=offscreen python3 tests/test_desktop_app.py` passed all checks (Direct Launch, Dashboard CPU/RAM/Disk graphs, Device Specs, Secure Boot/TPM, opt-in enable/disable lock, TOTP 2FA, Google PKCE/RS256 OIDC, and visual screenshot verified).
    - `python3 tests/test_e2e_and_owasp.py` passed (`CPU=4.10%`, `Total RSS=120.2 MB`).
    - Rebuilt and verified `.deb`, `.rpm`, `AppDir`, `.run`, and `SHA256SUMS` via `packaging/build_all.sh`.
- **Remaining:** None.

### Phase 8.1 (v1.1.0): Legacy `auth.json` Auto-Migration & Upgrade Fix
- **Completed:**
  - **Legacy `auth.json` Migration (`AuthService.cs`):** Fixed upgrade behavior when an operator already has a pre-Phase-8 `~/.local/share/sentinel-os-lite/auth.json` without `"LoginSecurityEnabled"`. `StoredCredential.LoginSecurityEnabled` now defaults to `false`, `CreateCredential` sets `LoginSecurityEnabled = true` explicitly when enabling security or bootstrapping via `SENTINEL_INIT_PASSWORD`, and `LoadOrBootstrap` migrates/removes legacy `auth.json` files lacking `LoginSecurityEnabled: true` so direct Dashboard launch works out-of-the-box without prompting for an old password.
  - **CLI & Packaging (`sentinel-os`, `build_rpm.sh`, `build_deb.sh`, `build_all.sh`):** Updated `--reset-password` messaging and bumped installers to `1.1.0` (`sentinel-os-lite-1.1.0-1.x86_64.rpm`, `sentinel-os-lite_1.1.0_amd64.deb`) so package upgrades cleanly replace `1.0.0-1`.
  - **Verified:**
    - C# Release build (`0 Warning(s)`, `0 Error(s)`).
    - `QT_QPA_PLATFORM=offscreen python3 tests/test_desktop_app.py`: passed legacy pre-Phase-8 `auth.json` migration regression test + full Desktop/OWASP suite.
    - `python3 tests/test_e2e_and_owasp.py`: passed (`CPU=3.69%`, `Total RSS=119.7 MB`), confirming web-mode `SENTINEL_INIT_PASSWORD` and SQLite persistence across restarts.
- **Remaining:** None.

### Phase 9 (v1.2.0): Vertical UI Redesign, Full Hardware Inventory (Disks/RAM/GPUs/NICs) & Process Kill with Sudo
- **Completed:**
  - **Vertical Navigation & Decluttered UI (`desktop_app.py`):** Replaced horizontal tab bar, redundant KPI banner, and technical header pills with a clean left sidebar (`Dashboard`, `Processes`, `Zombie Monitor`, `File Integrity`, `Security Alerts`, `Audit & Lab`) and streamlined scrollable Dashboard.
  - **Storage & Clickable Physical Disks (`hardware_probe.py`, `priv_hw_probe.py`, `desktop_app.py`):** Enumerates all NVMe/SATA drives (`/dev/nvme0n1`, `/dev/nvme1n1`, etc.) with model, capacity, serial number, live temperature (`hwmon`), SMART health status (UDisks2 + optional `pkexec` Deep Scan for `nvme smart-log` / `smartctl`), and clicking any disk displays its full partition table, filesystem formats (`btrfs`, `ext4`, `vfat`, `ntfs`, etc.), usage, mount points, and UUIDs.
  - **RAM DIMM Slots (`hardware_probe.py`, `priv_hw_probe.py`):** Collects total/used memory plus per-slot DIMM size, type, speed, manufacturer, and part/serial via non-root `udev` DMI properties, `/dev/mem` `dmidecode` if readable, or opt-in `pkexec` **Deep Hardware Scan (Sudo)** (cached `0600` in `$DATA_DIR/hardware_deep_cache.json`).
  - **Integrated & Dedicated GPUs + Live Graphs:** Discovers all GPUs (`/sys/class/drm`, `lspci`, `nvidia-smi`, Intel `i915` `rc6_residency_ms`, AMD `amdgpu`) with per-GPU live 60s `SparklineWidget` usage charts, VRAM, core/memory clocks, temperature, power, PCI slot, and connected displays, plus aggregate **GPU Usage (60s)** Dashboard graph.
  - **Network Adapters & Live Traffic:** Lists physical & wireless adapters with hardware model, driver, state, IPv4/IPv6, gateway, MAC, Wi-Fi SSID/dBm/bitrate, and 1 Hz live RX/TX KB/s.
  - **Process & Zombie Kill with Sudo (`KillProcessDialog`, `DesktopIpcServer.cs`, `hardware_probe.py`):** Added per-row `Kill` buttons, toolbar `Kill Selected` / `Kill Selected (Sudo)`, and Zombie `Kill / Reap (Sudo)` backed by CSRF-protected, PID/signal-validated (`SIGTERM`/`SIGKILL`/`SIGCHLD`, `pid > 1`, excluding SentinelOS PIDs) direct `os.kill` and `shell=False` `pkexec kill` execution logged in the SHA-256 `audit_log`.
  - **Packaging (`1.2.0`):** Bumped `.deb` and `.rpm` to `1.2.0` and rebuilt all installers in `dist/`.
- **Remaining:** None.

### Phase 9.1 (v1.2.1): Graph-Only Dashboard Startup & Click-to-Inspect Instance Panels
- **Completed:**
  - **Clickable Resource Graphs (`SparklineWidget` in `desktop_app.py`):** Added `clicked` signal, hover/selection highlighting, `"Click for details"` / `"Click to hide details"` hints, and auto-scaling throughput support for Network KB/s.
  - **Graph-Only Startup (`_build_dashboard_tab`):** Startup Dashboard displays only the 5 live resource graphs (**CPU & System**, **RAM Usage**, **Disks Usage**, **GPU Usage**, **Network Traffic**); all hardware detail tables remain collapsed (`detail_container.hide()`) until the user clicks a specific graph, which opens **only** that instance's detail panel (with toggle-on-reclick or `✕ Close Details`).
  - **Verification (`tests/test_desktop_app.py` & `1.2.1` packages):** Added `QTest.mouseClick` verification for graph-only startup, clicking each of `disk`, `ram`, `gpu`, `network`, and `cpu`, and toggling details back to hidden; bumped installers to `1.2.1`.
- **Remaining:** None.

### Phase 10 (v1.3.0): Modular UI Subpackage, Zero-Sudo System Cache, Native SquashFS `.AppImage` & GPG Signed Releases
- **Completed:**
  - **Modularized `desktop_app.py` into `ui/` Subpackage (`src/python/sentinel_engine/ui/`):** Split monolithic ~3,000-line file into `theme.py`, `ipc_client.py`, `widgets.py`, `auth_dialogs.py`, `main_window.py`, and `__init__.py`, keeping `desktop_app.py` as a compact entrypoint & compatibility re-export shim.
  - **Zero-Sudo System Hardware Cache (`priv_hw_probe.py`, `hardware_probe.py`, `sentinel-hw-probe.{service,timer}`):** Added `--output` atomic cache writer, hardened read-only systemd oneshot + timer (`/var/lib/sentinel-os-lite/hardware_cache.json`) bundled in both `.rpm` and `.deb` (`%post`/`postinst` & `%preun`/`prerm`), so DIMM RAM slots & SMART health populate automatically with zero sudo prompts.
  - **Real Type-2 SquashFS `.AppImage` (`appimage_runtime.cpp`, `build_appimage.sh`):** Built hardened C++20 ELF64 runtime (`AI\x02`) + SquashFS payload emitting executable `dist/SentinelOS-Lite-x86_64.AppImage` (`--appimage-offset`, `--appimage-extract`, and full AppRun execution).
  - **GPG Cryptographic Release Signing (`sign_release.sh`, `verify_release.sh`, `build_all.sh`):** RSA-4096 offline release signing generating `SENTINELOS-RELEASE-KEY.asc`, `SHA256SUMS.asc`, `.sig` detached signatures for every package/bundle, and an automated `verify_release.sh`.
- **Remaining:** None.

### Phase 10.5 (v1.4.0): SentinelOS Lite Clay Design System & UI Overhaul
- **Completed:**
  - **Design System Spec (`docs/DESIGN_SYSTEM_CLAY.md`) & Clay Theme (`ui/theme.py`):** Replaced dark theme with **SentinelOS Lite Clay** frosty-glass claymorphism on a pure `#FFFFFF` canvas, `CLAY_COLORS` palette (`#0369A1` primary, `#047857` success/RAM, `#7E22CE` disk violet, `#B45309` amber/GPU, `#0F766E` teal/network, `#B91C1C` crimson error/kill), `Wix Madefor Display` / `Instrument Sans` / `Spline Sans Mono` typography stacks with offline Linux fallbacks, `apply_clay_shadow`, `240px` left sidebar, `20px` outer grid spacing, pill buttons/badges, and recessed `#F1F6F9` wells.
  - **Tactile Clay Graphs & Detail Reveal (`ui/widgets.py`, `ui/main_window.py`, `ui/auth_dialogs.py`):** Rebuilt `SparklineWidget` with multi-layer ambient shadow, luminous selection glow ring, inner top specular highlight & bottom clay shade, recessed plot well, hover lift / active press compression, live endpoint indicator dot, `140ms` detail drawer fade-in, tabular monospace cells for PIDs/serials/UUIDs/MACs/hashes, and updated `AuthDialog`/`SecuritySettingsDialog` high-contrast Clay status colors.
  - **Aligned Web SOC Stylesheet (`wwwroot/css/sentinel.css`, `wwwroot/js/app.js`):** Updated optional loopback web console to matching `#FFFFFF` canvas, clay `box-shadow` containers, recessed `#F1F6F9` wells, pill buttons/badges, and Clay chart stroke colors.
  - **Verification & `v1.4.0` Packages:** Verified all C++, Python, PyQt6 offscreen Desktop (`desktop_dashboard_phase10_startup.png`, `desktop_dashboard_phase10_disk.png`), and Web/OWASP test suites plus GPG-signed `.rpm`, `.deb`, `.AppImage`, and `.run` `v1.4.0` artifacts.
- **Remaining:** None.

### Phase 10.6 (v1.5.0): Dark Teal-Obsidian Clay Overhaul & Working Analytics & Usage Tab
- **Completed:**
  - **Analytics Persistence, Rollups & Thermal Sensors (`database.py`, `hardware_probe.py`, `detection_engine.py`, `ipc_server.py`, `DesktopIpcServer.cs`):** Migrated `system_metrics` (`gpu_usage_percent`, `disk_read_kbps`, `disk_write_kbps`), added 5-minute `metrics_rollups` retention (`24h`/`7d`/`30d`), `get_alert_breakdown()`, `collect_thermal_sensors()` (CPU package + GPU + NVMe), `read_host_disk_io_bytes()`, rolling top process consumers, and validated `analytics_summary` IPC endpoint.
  - **Vector Icons, Dark Teal-Obsidian Clay Theme & Analytics Widgets (`ui/icons.py`, `ui/theme.py`, `ui/widgets.py`, `ui/analytics_widgets.py`):** Built dependency-free `QPainter` vector icons (`make_brand_badge_pixmap`, dual-state `make_nav_icon`, `make_action_icon`), `#0B161E`/`#0E1D26`/`#091319` dark clay QSS with sky-cyan `#38BDF8` active pills, `MultiSeriesTrendWidget`, `AlertDonutWidget`, `ThermalEnvelopeWidget`, and `AnalyticsKpiCard`.
  - **All 7 Desktop Tabs + Web CSS & `v1.5.0` Release (`ui/main_window.py`, `wwwroot/css/sentinel.css`, `build_rpm.sh`, `build_deb.sh`):** Updated persistent header KPI pills, empty states on Zombie/FIM tabs, circular icon action buttons on Alerts, uniform button sizes across all 7 tabs, visually verified all 7 rendered tab screenshots, and built GPG-signed `v1.5.0` installers.
- **Remaining:** None.

### Phase 10.7 (v1.5.1): Real-Time 1 Hz Live Analytics & 3-Way App-Logo Processes
- **Completed:**
  - **Real-Time `Live` Analytics Mode (`database.py`, `ipc_server.py`, `DesktopIpcServer.cs`, `ui/ipc_client.py`, `ui/analytics_widgets.py`, `ui/main_window.py`):** Added `Live` as the default `Analytics & Usage` window alongside `24h` | `7d` | `30d`, driving Live CPU Load, Live Memory, Disk I/O Rate/Volume, Open Alerts, 60-second CPU/RAM/GPU trend waveform, and Live Top Consumers directly from every `1 Hz` telemetry frame (`0 ms` lag vs Dashboard), while feeding `1 Hz` alert breakdown and zero-subprocess sysfs thermal sensors (`< 51 ms`) smoothly and preventing descender clipping in `AlertDonutWidget`.
  - **3-Way Processes Split & App Logos (`ui/app_icons.py`, `ui/icons.py`, `ui/main_window.py`):** Split the Processes tab into **Applications**, **System Processes**, and **All Processes** pill tabs with Freedesktop `.desktop` application names and crisp vector/desktop icons rendered in Column 0.
  - **Versioned `v1.5.1` Packages (`build_rpm.sh`, `build_deb.sh`, `README.md`, `tests/test_desktop_app.py`):** Bumped release metadata to `1.5.1-1` so `dnf upgrade` cleanly upgrades existing `1.5.0-1` installations.
- **Remaining:** None.

### Phase 11 (Planned — Tomorrow): Comprehensive Professional Technical Report (.docx)
- **Status:** `PLANNED — scheduled for next session (tomorrow).`
- **Target Deliverable:** `docs/SentinelOS_Lite_Technical_Report.docx` (generated reproducibly via an offline zero-dependency Python OOXML generator script and verified visually via LibreOffice PDF conversion `/usr/bin/libreoffice --headless --convert-to pdf`).
- **Tone & Structure:** Executive/senior-engineering professional tone with a formal cover page, Table of Contents outline, numbered sections, structured comparison tables, callout boxes, page headers/footers, and consistent visual hierarchy.
- **Required Technical Coverage (Every Aspect + Logic + Stack + Pros & Cons):**
  1. **Executive Summary & Project Objectives:** OS course alignment and real-world Linux endpoint/process security goals.
  2. **System Architecture & Polyglot Stack Analysis:** C++20 (`libsentinel_core.so`, `sentinel-core-cli`), C# (.NET 10 `SentinelOS.Server`), Python 3 (`sentinel_engine`, PyQt6 `ui/` subpackage, SQLite WAL), IPC boundaries (`P/Invoke` + `0600` Unix Domain Sockets with `SO_PEERCRED`), and detailed **Pros & Cons** of the polyglot design and each technology layer.
  3. **Low-Level Linux Kernel & Hardware Monitoring Logic:** `/proc` process & scheduler inspection, zombie (`Z`) state detection & parent reaping logic, OpenSSL EVP SHA-256 + `inotify` real-time FIM, POSIX syscall demonstrator, UEFI Secure Boot (`efivars`), TPM 2.0 (`/sys/class/tpm`), multi-NVMe physical disk/serial/health/partition/format probing, zero-sudo systemd hardware cache (`priv_hw_probe.py` + `sentinel-hw-probe.{service,timer}`) for RAM DIMM slots & NVMe SMART, Integrated (`i915` `rc6_residency_ms`) + Dedicated (`nvidia-smi` / `amdgpu`) GPU live telemetry, and Network interface/Wi-Fi/RX-TX logic — including **Pros & Cons** for each subsystem.
  4. **Detection Engine, Forensic Persistence & Controlled OS Lab:** All 7 detection rules, cooldown deduplication, SQLite WAL schema, tamper-evident SHA-256 hash-chained `audit_log` logic, CSV formula-injection neutralization & JSON export integrity digests, and all 6 sandboxed OS lab scenarios (**Pros & Cons**).
  5. **Security Engineering & OWASP Top 10 (2021) / ASVS Audit:** Portless 0-TCP-port desktop architecture, opt-in Security Panel (`PBKDF2-SHA256` 600k iterations, legacy `auth.json` auto-migration, RFC 6238 TOTP 2FA with replay protection & 8 single-use recovery codes, OAuth 2.0 PKCE + RS256 OIDC Google Sign-In), CSRF/lockout/path-traversal controls, and OWASP-hardened Process/Zombie Kill (`SIGTERM`/`SIGKILL`/`SIGCHLD`, `pid > 1`, `shell=False` `pkexec`) (**Pros & Cons**).
  6. **Standalone PyQt6 Desktop UI & UX Evolution:** Modular `ui/` subpackage, vertical sidebar navigation, graph-only startup with click-to-inspect drawers, and usability trade-offs (**Pros & Cons**).
  7. **Packaging, Distribution & Cryptographic Release Integrity:** `.rpm`, `.deb`, Type-2 SquashFS `.AppImage` (`appimage_runtime.cpp`), portable `.run`, offline RSA-4096 GPG signing (`SHA256SUMS.asc`, `.sig`, `SENTINELOS-RELEASE-KEY.asc`, `verify_release.sh`), and packaging **Pros & Cons**.
  8. **Testing, Performance Benchmarks & Project Evaluation:** C++/Python/PyQt6/E2E+OWASP verification results, measured CPU/RAM overhead, current limitations, and future roadmap.
- **Dedicated Screenshot Placeholder Locations (Embedded Bordered Figure Boxes Throughout Sections):**
  - Figure 1: Graph-Only Startup Dashboard (`CPU & System`, `RAM`, `Disks`, `GPU`, `Network` cards)
  - Figure 2: Disks Graph Clicked — Physical NVMe Drives, Serial Numbers, Health & Partitions/Formats Table
  - Figure 3: RAM Graph Clicked — Per-Slot DIMM Inventory
  - Figure 4: GPU Graph Clicked — Integrated & Dedicated GPUs Live Graphs & Telemetry
  - Figure 5: Network Graph Clicked — Adapters, IPs, Wi-Fi Signal & Live RX/TX Traffic
  - Figure 6: CPU & System Graph Clicked — Device Specifications, UEFI Secure Boot & TPM 2.0 Card
  - Figure 7: Processes Tab (Flat/Tree View) & Sudo (`pkexec`) Process Kill Dialog
  - Figure 8: Zombie Monitor Tab & Kill/Reap Action
  - Figure 9: File Integrity Monitoring (FIM) Tab & Real-Time `inotify` Alerts
  - Figure 10: Security Alerts Triage & Forensic Export View
  - Figure 11: In-App Security Panel (Opt-In Password, RFC 6238 2FA Authenticator & Google Sign-In)
  - Figure 12: Controlled OS Lab, C++ Syscall Demo & SHA-256 Audit Chain Verifier
  - Figure 13: CLI GPG Signature & Checksum Release Verification (`dist/verify_release.sh`)
- **Remaining:** Implement `.docx` generator script and verify final formatted output tomorrow.
