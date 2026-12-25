# Software Bill of Materials (SBOM) — SentinelOS Lite 1.5.1

SentinelOS Lite uses host system packages and standard libraries with **zero third-party PyPI, NuGet, or frontend CDN downloads** (OWASP A06: Vulnerable and Outdated Components).

## 1. Runtime & System Components

| Layer | Component | Version / Standard | License | Source / Origin |
|---|---|---|---|---|
| **Native Core (C++)** | GNU C++ (`g++`) / C++20 STL | GCC 16.2.1 (`libstdc++`) | GPLv3 w/ Runtime Exception | Host OS toolchain |
| **Native Core (C++)** | OpenSSL `libcrypto` (EVP SHA-256) | System OpenSSL 4.x / 3.x | Apache-2.0 | Host OS (`libcrypto`) |
| **Native Core (C++)** | Linux Kernel APIs (`procfs`, `inotify`, POSIX) | Linux ABI (`sys/inotify.h`, `unistd.h`) | GPL-2.0 (userspace syscall boundary) | Linux Kernel |
| **Detection Engine (Python)** | Python 3 Standard Library | Python 3.15.2 (`sqlite3`, `hashlib`, `ctypes`, `socket`, `csv`, `json`) | PSF-2.0 | Host OS Python runtime |
| **Native Desktop UI (Python)** | PyQt6 / Qt 6 | PyQt6 6.11.0 / Qt 6.11.2 (`python3-pyqt6`) | GPL-3.0 / LGPL-3.0 | Host OS distro package |
| **Engine & Gateway (C#)** | .NET 10 / ASP.NET Core Runtime | .NET 10.0.15 (`Microsoft.NET.Sdk.Web`) | MIT | Bundled self-contained in release installers |
| **Optional Web UI** | Vanilla HTML5 / CSS3 / ES6 JS / SVG | Self-authored, zero external CDNs | MIT | `src/csharp/SentinelOS.Server/wwwroot/` |

## 2. Third-Party Package Dependencies
- **Python (`pip` / PyPI):** None (`0` pip packages).
- **C# (`NuGet` third-party packages):** None (`0` `<PackageReference>` items).
- **JavaScript / CSS (`npm` / CDN):** None (`0` external scripts, fonts, or stylesheets).
