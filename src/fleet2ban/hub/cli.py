"""banhub CLI: run, init, token management, health, cert generation."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from fleet2ban.common.config import HubConfig, load_hub_config
from fleet2ban.common.logging import setup_logging
from fleet2ban.hub.app import create_app
from fleet2ban.hub.certs import generate_self_signed
from fleet2ban.hub.db import Database

DEFAULT_CONFIG = "/etc/fleet2ban/banhub.yaml"


def _config_path(args: argparse.Namespace) -> str | None:
    if args.config:
        return args.config
    if Path(DEFAULT_CONFIG).exists():
        return DEFAULT_CONFIG
    return None


def _load(args: argparse.Namespace) -> HubConfig:
    return load_hub_config(_config_path(args))


def _open_db(config: HubConfig) -> Database:
    db = Database(config.database)
    db.init_schema()
    return db


def _write_secret(path: str, value: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(value + "\n")
    os.chmod(target, 0o600)


def resolve_tls_files(config: HubConfig) -> tuple[str | None, str | None]:
    """Return cert/key paths, or raise ValueError if TLS is configured but files are missing."""
    cert = config.tls_cert
    key = config.tls_key
    if not cert and not key:
        return None, None
    if not cert or not key:
        raise ValueError("both tls_cert and tls_key must be set to enable TLS")
    missing = [path for path in (cert, key) if not Path(path).is_file()]
    if missing:
        raise ValueError(
            "TLS is configured but certificate or key file is missing: " + ", ".join(missing)
        )
    return cert, key


def cmd_init(args: argparse.Namespace) -> int:
    config = _load(args)
    db = _open_db(config)
    created = None
    token_file = args.token_file or args.admin_token_file or config.admin_token_file
    if not db.has_admin_token():
        _record, created = db.create_token("admin", "admin", None)
        if token_file:
            _write_secret(token_file, created)
        elif args.quiet:
            db.close()
            print("quiet init requires --token-file or admin_token_file", file=sys.stderr)
            return 2
    db.close()
    if created:
        if args.quiet:
            return 0
        print(created)
        print("admin token generated; store it securely", file=sys.stderr)
    elif not args.quiet:
        print("database already initialized", file=sys.stderr)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    import uvicorn

    config = _load(args)
    setup_logging(config.log_level)
    db = _open_db(config)
    if not db.has_admin_token():
        print("no admin token found; run `banhub init` first", file=sys.stderr)
        return 2
    try:
        ssl_certfile, ssl_keyfile = resolve_tls_files(config)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        db.close()
        return 2
    app = create_app(config, db)
    uvicorn.run(
        app,
        host=config.listen_host,
        port=config.listen_port,
        ssl_certfile=ssl_certfile,
        ssl_keyfile=ssl_keyfile,
        log_level=config.log_level.lower(),
    )
    return 0


def cmd_token_create(args: argparse.Namespace) -> int:
    config = _load(args)
    db = _open_db(config)
    role = args.role
    host_id = args.peer or args.host_id
    if role == "peer" and not host_id:
        print("peer tokens require --peer HOST", file=sys.stderr)
        return 2
    name = args.name or (host_id if host_id else role)
    record, plaintext = db.create_token(name, role, host_id)
    db.close()
    payload = {
        "id": record.id,
        "name": record.name,
        "role": record.role,
        "host_id": record.host_id,
        "token": plaintext,
    }
    print(json.dumps(payload))
    return 0


def cmd_token_list(args: argparse.Namespace) -> int:
    config = _load(args)
    db = _open_db(config)
    tokens = [
        {
            "id": item.id,
            "name": item.name,
            "role": item.role,
            "host_id": item.host_id,
            "revoked": item.revoked,
            "created_at": item.created_at,
        }
        for item in db.list_tokens(include_revoked=args.include_revoked)
    ]
    db.close()
    print(json.dumps({"tokens": tokens}, indent=2))
    return 0


def cmd_token_revoke(args: argparse.Namespace) -> int:
    config = _load(args)
    db = _open_db(config)
    ok = db.revoke_token(args.id)
    db.close()
    if not ok:
        print("token not found or already revoked", file=sys.stderr)
        return 1
    print(json.dumps({"id": args.id, "revoked": True}))
    return 0


def cmd_peer_list(args: argparse.Namespace) -> int:
    config = _load(args)
    db = _open_db(config)
    peers = db.list_peers()
    db.close()
    print(json.dumps({"peers": peers}, indent=2))
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    import httpx

    config = _load(args)
    scheme = "https" if config.tls_cert else "http"
    url = args.url or f"{scheme}://127.0.0.1:{config.listen_port}/v1/health"
    verify: bool | str = True
    if args.insecure:
        verify = False
    elif config.tls_cert:
        verify = config.tls_cert
    try:
        response = httpx.get(url, timeout=5.0, verify=verify)
        response.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        print(f"health check failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(response.json(), indent=2))
    return 0


def cmd_gen_cert(args: argparse.Namespace) -> int:
    cert, key = generate_self_signed(
        args.cert,
        args.key,
        common_name=args.cn,
        days=args.days,
        extra_sans=list(args.san or []),
    )
    print(json.dumps({"cert": str(cert), "key": str(key), "sans": list(args.san or [])}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="banhub", description="Fleet2Ban orchestrator")
    parser.add_argument("--config", "-c", help="path to banhub.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="initialize SQLite schema and admin token")
    init.add_argument("--admin-token-file", help="write generated admin token to this path")
    init.add_argument("--token-file", help="alias for --admin-token-file")
    init.add_argument("--quiet", action="store_true")
    init.set_defaults(func=cmd_init)

    run = sub.add_parser("run", help="run the FastAPI/uvicorn daemon")
    run.set_defaults(func=cmd_run)

    token = sub.add_parser("token", help="token management")
    token_sub = token.add_subparsers(dest="token_command", required=True)

    create = token_sub.add_parser("create", help="create a peer or admin token")
    create.add_argument("--peer", help="peer host_id")
    create.add_argument("--host-id", help="alias for --peer")
    create.add_argument("--name", help="token display name")
    create.add_argument("--role", choices=["peer", "admin"], default="peer")
    create.set_defaults(func=cmd_token_create)

    listing = token_sub.add_parser("list", help="list tokens (hashes are never shown)")
    listing.add_argument("--include-revoked", action="store_true")
    listing.set_defaults(func=cmd_token_list)

    revoke = token_sub.add_parser("revoke", help="revoke a token by id")
    revoke.add_argument("id", type=int)
    revoke.set_defaults(func=cmd_token_revoke)

    peer = sub.add_parser("peer", help="peer inspection")
    peer_sub = peer.add_subparsers(dest="peer_command", required=True)
    peer_list = peer_sub.add_parser("list")
    peer_list.set_defaults(func=cmd_peer_list)

    health = sub.add_parser("health", help="query GET /v1/health")
    health.add_argument("--url")
    health.add_argument("--insecure", action="store_true")
    health.set_defaults(func=cmd_health)

    cert = sub.add_parser("gen-cert", help="generate a self-signed TLS certificate")
    cert.add_argument("--cert", required=True)
    cert.add_argument("--key", required=True)
    cert.add_argument("--cn", default="banhub")
    cert.add_argument("--days", type=int, default=825)
    cert.add_argument("--san", action="append", default=[], help="extra SAN (hostname or IP); repeatable")
    cert.set_defaults(func=cmd_gen_cert)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
