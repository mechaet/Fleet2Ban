"""banprop CLI: run, push, unban, health, register."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from fleet2ban.agent.client import HubClient, HubError
from fleet2ban.agent.daemon import BanPropAgent
from fleet2ban.common.config import load_agent_config
from fleet2ban.common.logging import setup_logging

DEFAULT_CONFIG = "/etc/fleet2ban/banprop.yaml"


def _config_path(args: argparse.Namespace) -> str | None:
    if args.config:
        return args.config
    if Path(DEFAULT_CONFIG).exists():
        return DEFAULT_CONFIG
    return None


def _load(args: argparse.Namespace):
    overrides = {}
    if getattr(args, "hub_url", None):
        overrides["hub_url"] = args.hub_url
    token = getattr(args, "token", None) or os.environ.get("FLEET2BAN_TOKEN")
    token_file = getattr(args, "token_file", None) or os.environ.get("FLEET2BAN_TOKEN_FILE")
    if token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    if token:
        overrides["token"] = token
    if getattr(args, "host_id", None):
        overrides["host_id"] = args.host_id
    return load_agent_config(_config_path(args), overrides or None)


def cmd_run(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.log_level)
    agent = BanPropAgent(config)
    if args.once:
        agent.start()
        print(json.dumps({"active": agent.state.applied_remote, "hub_available": agent.hub_available}))
        return 0
    agent.run_forever()
    return 0


def cmd_push(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.log_level)
    agent = BanPropAgent(config)
    agent.state.load()
    agent.retry_queue.load()
    try:
        result = agent.push(args.ip, args.jail, args.bantime_or_expires, reason=args.reason)
    except Exception as exc:  # noqa: BLE001
        print(f"push failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


def cmd_unban(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.log_level)
    agent = BanPropAgent(config)
    agent.state.load()
    agent.retry_queue.load()
    try:
        result = agent.unban_local(args.ip, args.jail)
    except Exception as exc:  # noqa: BLE001
        print(f"unban failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    config = _load(args)
    client = HubClient(config)
    try:
        payload = client.health()
    except HubError as exc:
        print(f"health check failed: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    print(json.dumps(payload, indent=2))
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.log_level)
    client = HubClient(config)
    try:
        payload = client.heartbeat()
    except HubError as exc:
        print(f"register failed: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    print(json.dumps(payload, indent=2))
    return 0


def cmd_pull(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.log_level)
    agent = BanPropAgent(config)
    agent.state.load()
    result = agent.sync_once(bootstrap=True)
    print(json.dumps(result, default=str))
    return 0 if result.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="banprop", description="Fleet2Ban per-server agent")
    parser.add_argument("--config", "-c", help="path to banprop.yaml")
    parser.add_argument("--hub-url")
    parser.add_argument("--token")
    parser.add_argument("--token-file")
    parser.add_argument("--host-id")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the agent daemon")
    run.add_argument("--once", action="store_true", help="bootstrap once and exit")
    run.set_defaults(func=cmd_run)

    push = sub.add_parser("push", help="report a local ban to the hub")
    push.add_argument("ip")
    push.add_argument("jail")
    push.add_argument("bantime_or_expires", nargs="?")
    push.add_argument("--reason")
    push.set_defaults(func=cmd_push)

    unban = sub.add_parser("unban", help="report a local unban to the hub")
    unban.add_argument("ip")
    unban.add_argument("jail", nargs="?")
    unban.set_defaults(func=cmd_unban)

    health = sub.add_parser("health", help="query hub health")
    health.set_defaults(func=cmd_health)

    register = sub.add_parser("register", help="register / heartbeat with the hub")
    register.set_defaults(func=cmd_register)

    pull = sub.add_parser("pull", help="pull hub bans and apply deltas once")
    pull.set_defaults(func=cmd_pull)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
