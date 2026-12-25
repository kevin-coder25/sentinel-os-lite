<div align="center">

<img src="packaging/assets/sentinel-os-lite.svg" width="96" alt="SentinelOS Lite logo">

# SentinelOS Lite

**A Linux desktop app that watches processes and file integrity in real time.**

[![Tests](https://github.com/kevin-coder25/sentinel-os-lite/actions/workflows/tests.yml/badge.svg)](https://github.com/kevin-coder25/sentinel-os-lite/actions/workflows/tests.yml)
![Version](https://img.shields.io/badge/version-1.5.1-38BDF8)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-34D399)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![License: MIT](https://img.shields.io/badge/license-MIT-FBBF24)

</div>

![Dashboard](docs/screenshots/dashboard.png)

SentinelOS Lite is an Operating Systems course project. It reads live process data from `/proc`, detects zombie processes, watches files with `inotify` and SHA-256, and records what it finds in a tamper-evident audit log. By default it opens no TCP ports: its parts talk over Unix sockets that only your user can access.

## Features

- **Live dashboard:** CPU, RAM, disk, GPU and network graphs, updated every second. Click a graph for hardware details.
- **Processes:** applications and system processes, as a table or a parent-child tree, with kill actions (`pkexec` when root is needed).
- **Zombie monitor:** finds defunct processes and the parent that has not reaped them.
- **File integrity:** alerts when a watched file is modified, deleted or has its permissions changed.
- **Security alerts:** seven detection rules, with triage and CSV/JSON export.
- **Audit and OS lab:** a SHA-256 hash-chained log, six sandboxed lab scenarios and a system call demo.
- **Optional sign-in:** password, authenticator app (TOTP) with recovery codes, and Google sign-in.

## Screenshots

| Analytics & Usage | Processes |
|---|---|
| ![Analytics](docs/screenshots/analytics.png) | ![Processes](docs/screenshots/processes.png) |
| **File Integrity** | **Security Alerts** |
| ![File integrity](docs/screenshots/file-integrity.png) | ![Security alerts](docs/screenshots/security-alerts.png) |
| **Disk details** | **Audit & Lab** |
| ![Disk details](docs/screenshots/dashboard-disk-details.png) | ![Audit and lab](docs/screenshots/audit-lab.png) |

<sub>Taken from the running app. Serial numbers, UUIDs, host name and paths are masked, and the process list is trimmed.</sub>

## How it works

```mermaid
flowchart TD
    K["Linux kernel: /proc, inotify, system calls"] --> C["C++20 core<br/>processes, zombies, SHA-256"]
    C -->|P/Invoke| S["C# / .NET 10 engine<br/>sessions, 1 Hz collector"]
    S <-->|"Unix socket (0600)"| P["Python engine<br/>detection rules, SQLite, audit log"]
    U["PyQt6 desktop app"] <-->|"Unix socket (0600)"| S
    W["Optional web UI"] <-->|"127.0.0.1 only"| S
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Download

Get the installers from the [latest release](https://github.com/kevin-coder25/sentinel-os-lite/releases/latest). All are for x86_64.

| Package | Works on |
|---|---|
| `.deb` | Ubuntu 24.04, Ubuntu 26.04 and Debian 13 |
| `.rpm`, `.AppImage`, `.run` | Fedora 45 (they need glibc 2.44 and OpenSSL 4) |

On other distributions, build from source.

```bash
# Ubuntu and Debian
sudo apt install ./sentinel-os-lite_1.5.1_amd64.deb
sentinel-os

# Fedora
sudo dnf install ./sentinel-os-lite-1.5.1-1.x86_64.rpm
sentinel-os

# Fedora, without installing
sudo dnf install python3-pyqt6 squashfs-tools
chmod +x SentinelOS-Lite-x86_64.AppImage
./SentinelOS-Lite-x86_64.AppImage
```

To check your download, put all the release files in one folder and run `bash verify_release.sh`. The signing key fingerprint is `8D19 0973 B250 146B 35F5 A9A4 9C77 54EE 309A AB57`.

## Build from source

Developed on Fedora 45. The Ubuntu and Debian package is tested in containers; other distributions should work with equivalent packages, but have not been tested.

**1. Install the requirements** (Fedora)

```bash
sudo dnf install gcc-c++ cmake openssl-devel dotnet-sdk-10.0 python3-pyqt6
```

**2. Clone and build**

```bash
git clone https://github.com/kevin-coder25/sentinel-os-lite.git
cd sentinel-os-lite
cmake -S src/cpp -B build/cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/cpp -j
dotnet build src/csharp/SentinelOS.Server -c Release --configfile src/csharp/NuGet.Config
```

**3. Run**

```bash
./scripts/sentinel-os
```

### Other modes

```bash
./scripts/sentinel-os --cli status                # command line
./scripts/sentinel-os --cli ps --limit 15
./scripts/sentinel-os --cli lab all
./scripts/sentinel-os --web-mode --port 8080      # web UI at http://127.0.0.1:8080
./scripts/sentinel-os --reset-password            # turn sign-in off and clear saved credentials
```

## Building installers

```bash
sudo dnf install rpm-build dpkg squashfs-tools desktop-file-utils gnupg2 podman
./packaging/build_all.sh
./dist/verify_release.sh
```

This writes signed `.deb`, `.rpm`, `.AppImage` and `.run` packages to `dist/`. The first run creates a signing key in `build/gpg/`. That key is private and has no passphrase: back it up somewhere safe and never commit it. The .NET runtime is bundled from the machine you build on, so build on the distribution you are targeting. On Fedora, the `.deb` is built in an Ubuntu 24.04 container by `packaging/build_deb_container.sh`.

## Tests

The desktop and web tests use the published server, so publish it first:

```bash
dotnet publish src/csharp/SentinelOS.Server -c Release --use-current-runtime --self-contained true \
  --configfile src/csharp/NuGet.Config -o build/publish/server

./build/cpp/test_sentinel_core
python3 -m unittest discover -s tests -p "test_python_*.py" -v
QT_QPA_PLATFORM=offscreen python3 tests/test_desktop_app.py
python3 tests/test_e2e_and_owasp.py
```

## Security

- Unix sockets, credentials and the database are readable only by their owner (`0600`), and socket peers are checked by user ID.
- Passwords are stored as PBKDF2-SHA256 hashes (600,000 iterations), with lockout after five failed attempts.
- Web mode listens on `127.0.0.1` only, rejects other `Host` headers, and uses CSRF tokens and a strict content security policy.
- No third-party pip, NuGet or CDN packages are used.

Read [SECURITY.md](SECURITY.md) for known limits and how to report a problem, and [docs/OWASP_SECURITY_AUDIT.md](docs/OWASP_SECURITY_AUDIT.md) for the project's own OWASP Top 10 self-assessment.

## Limitations

- Processes are polled once a second, so very short-lived ones can be missed.
- It detects file changes but does not block them. It is a learning and monitoring tool, not a replacement for antivirus or EDR.

## Operating Systems topics covered

| Topic | Where |
|---|---|
| System calls | [`syscall_demo.cpp`](src/cpp/src/syscall_demo.cpp) |
| Processes and scheduling | [`proc_monitor.cpp`](src/cpp/src/proc_monitor.cpp) |
| Zombie processes | [`zombie_detector.cpp`](src/cpp/src/zombie_detector.cpp) |
| File system and permissions | [`fim_engine.cpp`](src/cpp/src/fim_engine.cpp) |
| Inter-process communication | [`ipc_server.py`](src/python/sentinel_engine/ipc_server.py), [`DesktopIpcServer.cs`](src/csharp/SentinelOS.Server/Services/DesktopIpcServer.cs) |
| Lab scenarios | [`lab_scenarios.py`](src/python/sentinel_engine/lab_scenarios.py) |

## More documentation

[Architecture](docs/ARCHITECTURE.md) · [Design system](docs/DESIGN_SYSTEM_CLAY.md) · [Software bill of materials](docs/SBOM.md) · [Project report (.docx)](docs/SentinelOS_Lite_Project_Report.docx) · [Development log](PROJECT_LOGS.md)

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). PyQt6 is installed separately and has its own license (GPL v3 or commercial).
