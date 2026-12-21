#!/usr/bin/env python3
"""Read-only nftables configuration preflight; never applies firewall rules."""
from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from typing import Callable


class FirewallPreflightError(RuntimeError):
    """The firewall configuration cannot be safely validated."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def validate_nftables_config(
    config_path: str | Path = "/etc/nftables.conf",
    *,
    runner: Runner = subprocess.run,
    timeout: int = 15,
) -> dict[str, object]:
    """Validate a regular, non-symlink config with nft -c only."""
    path = Path(config_path)
    try:
        if path.is_symlink() or not path.is_file():
            raise FirewallPreflightError(
                "Konfigurační cesta neexistuje, není běžným souborem nebo je symlink."
            )
        if path.stat().st_size == 0:
            raise FirewallPreflightError("Konfigurační soubor nftables je prázdný.")
        if not os.access(path, os.R_OK):
            raise FirewallPreflightError("Konfigurační soubor nftables nelze číst.")
    except OSError as exc:
        raise FirewallPreflightError(f"Nelze bezpečně ověřit konfigurační soubor: {exc}") from exc

    try:
        result = runner(
            ["nft", "-c", "-f", str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise FirewallPreflightError("Příkaz nft není nainstalován.") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallPreflightError(
            f"Validace nftables překročila časový limit {timeout} s."
        ) from exc
    except OSError as exc:
        raise FirewallPreflightError(f"Validaci nftables se nepodařilo spustit: {exc}") from exc

    detail = (result.stderr or result.stdout or "").strip()
    if result.returncode != 0:
        raise FirewallPreflightError(
            f"nftables konfigurace neprošla syntaktickou kontrolou: {detail[:500] or 'bez podrobností'}"
        )

    return {
        "valid": True,
        "config_path": str(path),
        "detail": detail[:500],
        "applied": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "config",
        nargs="?",
        default="/etc/nftables.conf",
        help="cesta ke konfiguraci nftables (výchozí /etc/nftables.conf)",
    )
    args = parser.parse_args()
    try:
        result = validate_nftables_config(args.config)
    except FirewallPreflightError as exc:
        print(f"CHYBA: {exc}")
        return 1
    print(f"OK: syntaktická kontrola nftables prošla: {result['config_path']}")
    print("Pravidla nebyla načtena a aktivní firewall nebyl změněn.")
    if result["detail"]:
        print(result["detail"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
