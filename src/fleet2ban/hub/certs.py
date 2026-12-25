"""Self-signed TLS certificate generation via openssl."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def generate_self_signed(
    cert_path: str | Path,
    key_path: str | Path,
    common_name: str = "banhub",
    days: int = 825,
    extra_sans: list[str] | None = None,
) -> tuple[Path, Path]:
    cert = Path(cert_path)
    key = Path(key_path)
    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)

    sans = ["DNS:localhost", "DNS:" + common_name, "IP:127.0.0.1"]
    if extra_sans:
        sans.extend(extra_sans)
    san_value = ",".join(dict.fromkeys(sans))

    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:4096",
        "-sha256",
        "-days",
        str(int(days)),
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-subj",
        f"/CN={common_name}",
        "-addext",
        f"subjectAltName={san_value}",
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    os.chmod(key, 0o600)
    os.chmod(cert, 0o644)
    return cert, key
