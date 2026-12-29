#!/usr/bin/env python3
"""Fail-closed trust-boundary check for root-loaded optional shell modules.

This is a filesystem hygiene gate, not a sandbox or proof that code is benign.
"""
from __future__ import annotations

import argparse
import hashlib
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


def verify_extra_module(root_dir: Path, module_path: Path, expected_uid: int = 0, manifest_path: Path | None = None) -> None:
    """Verify ownership, type, link count and permissions before Bash source."""
    root_dir = Path(root_dir)
    module_path = Path(module_path)
    _reject_symlink_components(root_dir)
    _reject_symlink_components(module_path)
    # Ancestors must not be replaceable by an untrusted user. The only
    # writable exception is a root-owned sticky directory such as /tmp.
    current = Path(root_dir.anchor)
    for part in root_dir.parts[1:-1]:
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
    if manifest_path is not None:
        verify_extra_module_manifest(root_dir, Path(manifest_path), expected_uid)


def verify_extra_module_manifest(root_dir: Path, manifest_path: Path, expected_uid: int = 0) -> None:
    """Verify every optional module against a protected local SHA-256 manifest.

    This detects accidental or uncoordinated changes. It is not an authenticity
    mechanism: an actor able to replace both the manifest and modules can
    recalculate hashes. Signed release metadata is a separate future layer.
    """
    root_dir = Path(root_dir)
    expected_path = root_dir / "config" / "extra-modules.sha256"
    if manifest_path != expected_path:
        raise ModuleTrustError("Manifest musí být přesně config/extra-modules.sha256.")
    _reject_symlink_components(manifest_path)

    config_dir = _lstat(expected_path.parent)
    if not stat.S_ISDIR(config_dir.st_mode):
        raise ModuleTrustError("Adresář config není běžný adresář.")
    if config_dir.st_uid != expected_uid or config_dir.st_mode & 0o022:
        raise ModuleTrustError("Adresář config nemá bezpečného vlastníka nebo oprávnění.")

    manifest_info = _lstat(manifest_path)
    if not stat.S_ISREG(manifest_info.st_mode):
        raise ModuleTrustError("Manifest není běžný soubor.")
    if manifest_info.st_uid != expected_uid or manifest_info.st_mode & 0o022:
        raise ModuleTrustError("Manifest nemá bezpečného vlastníka nebo oprávnění.")
    if manifest_info.st_nlink != 1:
        raise ModuleTrustError("Hardlinky manifestu nejsou povoleny.")

    try:
        lines = manifest_path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ModuleTrustError(f"Manifest nelze bezpečně načíst: {exc}") from exc
    entries: dict[str, str] = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_-]+\.sh)", line)
        if not match:
            raise ModuleTrustError("Manifest obsahuje neplatný řádek.")
        digest, name = match.groups()
        if name in entries:
            raise ModuleTrustError(f"Manifest obsahuje duplicitní modul: {name}")
        entries[name] = digest

    module_dir = root_dir / "modules" / "extra"
    actual_names = sorted(path.name for path in module_dir.iterdir() if path.name.endswith(".sh"))
    if sorted(entries) != actual_names:
        raise ModuleTrustError("Manifest a skutečný seznam doplňků se neshodují.")

    for name, expected_digest in entries.items():
        module = module_dir / name
        module_info = _lstat(module)
        if not stat.S_ISREG(module_info.st_mode):
            raise ModuleTrustError(f"Doplněk {name} není běžný soubor.")
        if module_info.st_uid != expected_uid or module_info.st_mode & 0o022 or module_info.st_nlink != 1:
            raise ModuleTrustError(f"Doplněk {name} nemá bezpečného vlastníka, oprávnění nebo počet odkazů.")
        try:
            actual_digest = hashlib.sha256(module.read_bytes()).hexdigest()
        except OSError as exc:
            raise ModuleTrustError(f"Nelze ověřit hash modulu {name}: {exc}") from exc
        if actual_digest != expected_digest:
            raise ModuleTrustError(f"Kontrolní SHA-256 nesouhlasí pro modul {name}.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Kontrola důvěryhodnosti volitelného modulu před source.")
    parser.add_argument("--root-dir", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--expected-uid", type=int, default=0)
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    try:
        verify_extra_module(args.root_dir, args.module, args.expected_uid, args.manifest)
    except (ModuleTrustError, OSError, ValueError) as exc:
        print(f"ODMITNUTO: {exc}", file=sys.stderr)
        return 1
    print("OK: vlastník, typ, cesty a oprávnění modulu jsou přijatelné.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
