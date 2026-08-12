"""hashcat presence check + per-OS install guidance (HashForge §4.3).

HashForge runs without hashcat (identify + profile work), but cracking needs the binary on PATH.
When it's missing the UI shows the install commands for the detected OS. ``hashcat_status()`` is an
*active* check — it actually invokes ``hashcat --version``, not just a PATH lookup — so "available"
means the binary really ran, not merely that a file exists.
"""
from __future__ import annotations

import platform

from . import engine

# Pinned to the hashcat release the Windows steps download. Bump both together.
HASHCAT_VERSION = "6.2.6"

INSTALL_OPTIONS: dict[str, dict] = {
    "windows": {
        "label": "Windows (PowerShell)",
        "steps": [
            {"note": "Install 7-Zip to unpack hashcat's .7z release", "cmd": "winget install 7zip.7zip"},
            {"note": "Download the official binary from hashcat.net",
             "cmd": f'curl.exe -L -o "$env:USERPROFILE\\hashcat.7z" https://hashcat.net/files/hashcat-{HASHCAT_VERSION}.7z'},
            {"note": "Extract it into a tools folder",
             "cmd": '& "$env:ProgramFiles\\7-Zip\\7z.exe" x "$env:USERPROFILE\\hashcat.7z" -o"$env:USERPROFILE\\tools" -y'},
            {"note": "Add it to your user PATH (persistent)",
             "cmd": f'[Environment]::SetEnvironmentVariable("Path", '
                    f'[Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\\tools\\hashcat-{HASHCAT_VERSION}", "User")'},
            {"note": "Open a NEW terminal, then verify", "cmd": "hashcat --version"},
        ],
    },
    "darwin": {
        "label": "macOS (Homebrew)",
        "steps": [
            {"note": "Install via Homebrew", "cmd": "brew install hashcat"},
            {"note": "Verify", "cmd": "hashcat --version"},
        ],
    },
    "linux": {
        "label": "Linux",
        "steps": [
            {"note": "Debian / Ubuntu", "cmd": "sudo apt update && sudo apt install -y hashcat"},
            {"note": "Fedora", "cmd": "sudo dnf install -y hashcat"},
            {"note": "Arch", "cmd": "sudo pacman -S hashcat"},
            {"note": "Verify", "cmd": "hashcat --version"},
        ],
    },
}

_DOCS_URL = "https://hashcat.net/hashcat/"


def detect_os() -> str:
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    if system == "darwin":
        return "darwin"
    return "linux"


def hashcat_status() -> dict:
    """Active availability check plus install guidance. 'available' is True only if
    ``hashcat --version`` actually returned a version string."""
    version = engine.version()  # runs `hashcat --version`
    available = version is not None
    detected = detect_os()
    return {
        "available": available,
        "version": version,
        "path": engine.hashcat_path(),
        "docs_url": _DOCS_URL,
        "install": {
            "detected_os": detected,
            "options": INSTALL_OPTIONS,
        },
    }
