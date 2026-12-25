"""CLI helpers, cert generation, and validation utilities."""

from __future__ import annotations

from pathlib import Path

from fleet2ban.common.netutil import ValidationError, normalize_ip, parse_networks, validate_jail
from fleet2ban.hub.certs import generate_self_signed
from fleet2ban.hub.cli import main as hub_main
from fleet2ban.common.config import HubConfig
from fleet2ban.hub.db import Database


def test_normalize_and_jail_validation() -> None:
    assert normalize_ip("203.0.113.10") == "203.0.113.10"
    assert normalize_ip("2001:db8::1") == "2001:db8::1"
    try:
        normalize_ip("999.1.1.1")
        raise AssertionError("expected invalid IP")
    except ValidationError:
        pass
    assert validate_jail("sshd") == "sshd"
    try:
        validate_jail("../etc")
        raise AssertionError("expected invalid jail")
    except ValidationError:
        pass
    nets = parse_networks(["127.0.0.0/8"])
    assert str(nets[0]) == "127.0.0.0/8"


def test_self_signed_cert(tmp_path: Path) -> None:
    cert, key = generate_self_signed(tmp_path / "cert.pem", tmp_path / "key.pem", common_name="banhub-test")
    assert cert.exists()
    assert key.exists()
    assert "BEGIN CERTIFICATE" in cert.read_text()
    assert "BEGIN" in key.read_text()


def test_hub_init_and_token_cli(tmp_path: Path, capsys) -> None:
    config_path = tmp_path / "banhub.yaml"
    db_path = tmp_path / "banhub.sqlite"
    token_path = tmp_path / "admin.token"
    config_path.write_text(
        f"database: {db_path}\nadmin_token_file: {token_path}\nlisten_port: 8443\n",
        encoding="utf-8",
    )
    assert hub_main(["--config", str(config_path), "init", "--token-file", str(token_path), "--quiet"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert token_path.exists()
    token_text = token_path.read_text(encoding="utf-8").strip()
    assert token_text
    assert oct(token_path.stat().st_mode & 0o777) == "0o600"
    db = Database(str(db_path))
    db.init_schema()
    assert db.has_admin_token()
    db.close()
    assert hub_main(["--config", str(config_path), "token", "create", "--peer", "web-1"]) == 0
    out = capsys.readouterr().out
    assert "web-1" in out
    assert hub_main(["--config", str(config_path), "token", "list"]) == 0
