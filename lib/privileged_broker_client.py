#!/usr/bin/env python3
"""Small, fail-closed client for the privileged router-control broker."""
from __future__ import annotations

import grp
import json
import socket
import stat
from pathlib import Path

DEFAULT_SOCKET = "/run/router-control/broker.sock"
MAX_RESPONSE_BYTES = 65536
ALLOWED_ACTIONS = frozenset({"metrics", "status", "diagnostics"})


class BrokerClientError(RuntimeError):
    """Broker transport or response validation failed."""


def _validate_socket(path: Path) -> None:
    try:
        info = path.lstat()
        expected_gid = grp.getgrnam("router-control-broker").gr_gid
    except (OSError, KeyError) as exc:
        raise BrokerClientError("Broker socket nebo transportní skupina nejsou dostupné.") from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise BrokerClientError("Cesta brokeru není Unix socket.")
    if info.st_uid != 0 or info.st_gid != expected_gid:
        raise BrokerClientError("Vlastník nebo skupina broker socketu neodpovídá.")
    if stat.S_IMODE(info.st_mode) != 0o660:
        raise BrokerClientError("Práva broker socketu neodpovídají očekávanému režimu 0660.")


def request(action: str, *, socket_path: str = DEFAULT_SOCKET) -> dict[str, object]:
    """Send one bounded request and validate the broker's complete response."""
    if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
        raise BrokerClientError("Požadovaná akce není klientem podporována.")
    path = Path(socket_path)
    _validate_socket(path)
    payload = (json.dumps({"action": action}, separators=(",", ":")) + "\n").encode("utf-8")
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.settimeout(3.0)
        client.connect(str(path))
        client.sendall(payload)
        response = bytearray()
        while b"\n" not in response and len(response) <= MAX_RESPONSE_BYTES:
            chunk = client.recv(min(4096, MAX_RESPONSE_BYTES + 1 - len(response)))
            if not chunk:
                break
            response.extend(chunk)
    except OSError as exc:
        raise BrokerClientError(f"Komunikace s brokerem selhala: {exc}") from exc
    finally:
        client.close()
    if (
        len(response) > MAX_RESPONSE_BYTES
        or b"\n" not in response
        or response.count(b"\n") != 1
        or not response.endswith(b"\n")
    ):
        raise BrokerClientError("Broker vrátil neplatné rámování odpovědi.")
    try:
        parsed = json.loads(bytes(response[:-1]).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerClientError("Broker vrátil neplatný JSON.") from exc
    if not isinstance(parsed, dict) or parsed.get("ok") not in (True, False):
        raise BrokerClientError("Broker vrátil neplatnou strukturu odpovědi.")
    if parsed["ok"] is True:
        if set(parsed) != {"ok", "result"} or not isinstance(parsed["result"], str):
            raise BrokerClientError("Broker vrátil neplatný výsledek.")
    elif set(parsed) != {"ok", "error"} or not isinstance(parsed["error"], str):
        raise BrokerClientError("Broker vrátil neplatnou chybovou odpověď.")
    return parsed


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=sorted(ALLOWED_ACTIONS))
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    args = parser.parse_args()
    try:
        result = request(args.action, socket_path=args.socket)
    except BrokerClientError as exc:
        parser.exit(2, f"CHYBA brokeru: {exc}\n")
    if result["ok"]:
        print(result["result"], end="")
        return 0
    parser.exit(3, f"Broker odmítl požadavek: {result['error']}\n")


if __name__ == "__main__":
    raise SystemExit(main())
