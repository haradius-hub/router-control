#!/usr/bin/env python3
"""Fail-closed trust-boundary check for root-loaded optional shell modules.

This is a filesystem hygiene gate, not a sandbox or proof that code is benign.
"""
from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path


class ModuleTrustError(ValueError):
    pass


def _lstat(path: Path) -> os.stat_result:
    try:
        return path.lstat()
    except OSError as exc:
        raise ModuleTrustError(f"Nelze bezpečně ověřit cestu {path}: {exc}") from exc


def _reject_symlink_components(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ModuleTrustError("Cesta musí být absolutní a nesmí obsahovat '..'.")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if stat.S_ISLNK(_lstat(current).st_mode):
            raise ModuleTrustError(f"Symlink v cestě není povolen: {current}")


def verify_extra_module(root_dir: Path, module_path: Path, expected_uid: int = 0) -> None:
    """Verify ownership, type, link count and permissions before Bash source."""
    root_dir = Path(root_dir)
    module_path = Path(module_path)
    _reject_symlink_components(root_dir)
    _reject_symlink_components(module_path)
    # Ancestors must not be replaceable by an untrusted user. The only
    # writable exception is a root-owned sticky directory such as /tmp.
    current = Path(root_dir.anchor)
    for part in root_dir.parts[1:-0 or None]:
        current = current / part
        ancestor = _lstat(current)
        if not stat.S_ISDIR(ancestor.st_mode):
            raise ModuleTrustError(f"Nadřazená cesta není adresář: {current}")
        sticky_root_tmp = bool(ancestor.st_mode & stat.S_ISVTX) and ancestor.st_uid == 0
        if ancestor.st_uid != expected_uid and not sticky_root_tmp:
            raise ModuleTrustError(f"Nadřazený adresář nemá důvěryhodného vlastníka: {current}")
        if ancestor.st_mode & 0o022 and not sticky_root_tmp:
            raise ModuleTrustError(f"Nadřazený adresář je skupinově nebo veřejně zapisovatelný: {current}")

    expected_dir = root_dir / "modules" / "extra"
    if module_path.parent != expected_dir:
        raise ModuleTrustError("Modul musí být přímým potomkem modules/extra/.")
    if module_path.suffix != ".sh" or not re.fullmatch(r"[A-Za-z0-9_-]+", module_path.stem):
        raise ModuleTrustError("Neplatný název shellového modulu.")

    # Every directory below the trusted installation root must be owned by
    # expected_uid and not writable by group/others. This also closes the
    # practical pathname-replacement race before Bash source opens the file.
    for directory in (root_dir, root_dir / "modules", expected_dir):
        info = _lstat(directory)
        if not stat.S_ISDIR(info.st_mode):
            raise ModuleTrustError(f"Není to běžný adresář: {directory}")
        if info.st_uid != expected_uid:
            raise ModuleTrustError(f"Adresář nemá očekávaného vlastníka UID {expected_uid}: {directory}")
        if info.st_mode & 0o022:
            raise ModuleTrustError(f"Adresář je zapisovatelný skupinou nebo ostatními: {directory}")

    info = _lstat(module_path)
    if not stat.S_ISREG(info.st_mode):
        raise ModuleTrustError("Doplněk není běžný soubor.")
    if info.st_uid != expected_uid:
        raise ModuleTrustError(f"Soubor nemá očekávaného vlastníka UID {expected_uid}.")
    if info.st_mode & 0o022:
        raise ModuleTrustError("Soubor je zapisovatelný skupinou nebo ostatními.")
    if info.st_nlink != 1:
        raise ModuleTrustError("Hardlinky doplňků nejsou povoleny.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Kontrola důvěryhodnosti volitelného modulu před source.")
    parser.add_argument("--root-dir", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--expected-uid", type=int, default=0)
    args = parser.parse_args()
    try:
        verify_extra_module(args.root_dir, args.module, args.expected_uid)
    except (ModuleTrustError, OSError, ValueError) as exc:
        print(f"ODMITNUTO: {exc}", file=sys.stderr)
        return 1
    print("OK: vlastník, typ, cesty a oprávnění modulu jsou přijatelné.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
