"""Check-only nftables batch boundary for the future rollback worker.

This module can validate a generated batch with nftables check mode. It never
applies rules, acquires transaction locks, reads journals, or authorizes rollback.
"""
from __future__ import annotations

import subprocess
from typing import Callable

MAX_NFT_BATCH_BYTES = 256 * 1024
MAX_NFT_OUTPUT_BYTES = 64 * 1024
DEFAULT_NFT_CHECK_TIMEOUT = 10
_TABLE = "inet router_control_zones"
_CHAIN = "add chain inet router_control_zones zone_forward"
_RULE_PREFIX = "add rule inet router_control_zones zone_forward "


def _has_unquoted_separator(line: str) -> bool:
    """Reject nft command separators outside quoted rule comments."""
    quoted = False
    escaped = False
    for char in line:
        if escaped:
            escaped = False
            continue
        if quoted and char == "\\":
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            return True
    return quoted or escaped


class FirewallNftCheckError(RuntimeError):
    """The proposed nftables batch could not be safely checked."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def check_rollback_batch(
    batch: str,
    *,
    runner: Runner = subprocess.run,
    timeout: int = DEFAULT_NFT_CHECK_TIMEOUT,
) -> dict[str, object]:
    """Run nftables syntax/semantic check only; never apply the supplied batch.

    The caller must obtain the batch from the strict internal rollback planner.
    The only accepted forms are an exact owned-table replacement or the exact
    single-table deletion required when the prior snapshot state was absent.
    This boundary rejects broad ruleset operations and uses a fixed argv,
    stdin-only input, bounded output and a short timeout.
    """
    if not isinstance(batch, str) or not batch or "\x00" in batch:
        raise FirewallNftCheckError("Dávka nftables je prázdná nebo neplatná.")
    try:
        encoded = batch.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FirewallNftCheckError("Dávka nftables není platné UTF-8.") from exc
    if len(encoded) > MAX_NFT_BATCH_BYTES:
        raise FirewallNftCheckError("Dávka nftables překračuje limit velikosti.")
    if type(timeout) is not int or not 1 <= timeout <= 30:
        raise FirewallNftCheckError("Časový limit kontroly musí být 1 až 30 sekund.")

    normalized = batch.strip()
    lines = normalized.splitlines()
    if not lines or len(lines) > 2048:
        raise FirewallNftCheckError("Dávka obsahuje nepovolený počet řádků.")
    # Accept only the exact table-removal form for a previously absent table,
    # or the exact table-replacement shape emitted by the restore batch builder.
    # Neither form can address another table or introduce arbitrary commands.
    remove_only = (
        len(lines) == 1
        and lines[0].strip() == f"delete table {_TABLE}"
    )
    replace_owned = (
        len(lines) >= 3
        and lines[0].strip() == f"delete table {_TABLE}"
        and lines[1].strip() == f"add table {_TABLE}"
        and lines[2].strip() == _CHAIN
        and all(line.startswith(_RULE_PREFIX) for line in lines[3:])
    )
    if not (remove_only or replace_owned):
        raise FirewallNftCheckError(
            "Dávka neodpovídá přesnému schématu odstranění nebo obnovy vlastněné tabulky."
        )
    if any(not line.strip() for line in lines):
        raise FirewallNftCheckError("Dávka obsahuje prázdný příkaz.")
    if any(_has_unquoted_separator(line) for line in lines):
        raise FirewallNftCheckError("Dávka obsahuje oddělovač dalších nftables příkazů.")
    normalized += "\n"

    try:
        result = runner(
            ["nft", "-c", "-f", "-"],
            input=normalized,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise FirewallNftCheckError("Příkaz nft není dostupný.") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallNftCheckError("Kontrola dávky nftables překročila časový limit.") from exc
    except OSError as exc:
        raise FirewallNftCheckError(f"Kontrolu dávky nftables nelze spustit: {exc}") from exc

    if not isinstance(result, subprocess.CompletedProcess):
        raise FirewallNftCheckError("Runner nftables vrátil neplatný výsledek.")
    if not isinstance(result.stdout, str) or not isinstance(result.stderr, str):
        raise FirewallNftCheckError("Výstup kontroly nftables nemá textový formát.")
    stdout = result.stdout
    stderr = result.stderr
    if len(stdout.encode("utf-8", errors="replace")) > MAX_NFT_OUTPUT_BYTES:
        raise FirewallNftCheckError("Výstup kontroly nftables překračuje limit.")
    if len(stderr.encode("utf-8", errors="replace")) > MAX_NFT_OUTPUT_BYTES:
        raise FirewallNftCheckError("Chybový výstup kontroly nftables překračuje limit.")
    if result.returncode != 0:
        detail = (stderr or stdout).strip()
        raise FirewallNftCheckError(
            "nftables odmítl kontrolní dávku: " + (detail[:300] or "bez podrobností")
        )
    return {
        "checked": True,
        "applied": False,
        "mutated": False,
        "command": ["nft", "-c", "-f", "-"],
    }
