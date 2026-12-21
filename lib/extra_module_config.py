#!/usr/bin/env python3
"""Safely update the optional-module list in router.conf."""
from __future__ import annotations

import argparse
import os
import re
import shlex
import stat
import tempfile
from pathlib import Path

ASSIGNMENT = re.compile(r"^DISABLED_MODULES=(\(.*\))\s*(?:#.*)?$")


def available_modules(extra_dir: Path) -> set[str]:
    if not extra_dir.is_dir() or extra_dir.is_symlink():
        raise ValueError("Adresář doplňků neexistuje nebo není bezpečný adresář.")
    return {p.stem for p in extra_dir.iterdir()
            if p.is_file() and not p.is_symlink() and p.suffix == ".sh"
            and re.fullmatch(r"[a-zA-Z0-9_-]+", p.stem)}


def read_disabled(config_path: Path, known: set[str]) -> tuple[str, list[str]]:
    if config_path.is_symlink() or not config_path.is_file():
        raise ValueError("Konfigurační soubor není běžný soubor nebo je symlink.")
    content = config_path.read_text(encoding="utf-8")
    lines = content.splitlines(keepends=True)
    matches = [(i, ASSIGNMENT.fullmatch(line.rstrip("\n"))) for i, line in enumerate(lines)]
    matches = [(i, m) for i, m in matches if m]
    if len(matches) != 1:
        raise ValueError("V konfiguraci musí být právě jeden řádek DISABLED_MODULES=(...).")
    index, match = matches[0]
    body = match.group(1)[1:-1].strip()
    values = shlex.split(body) if body else []
    if len(values) != len(set(values)) or any(v not in known for v in values):
        raise ValueError("DISABLED_MODULES obsahuje duplicitní nebo neznámý modul.")
    return "".join(lines), values


def set_enabled(config_path: Path, extra_dir: Path, enabled: list[str]) -> list[str]:
    known = available_modules(extra_dir)
    if len(enabled) != len(set(enabled)) or any(name not in known for name in enabled):
        raise ValueError("Seznam aktivních modulů obsahuje duplicitní nebo neznámý název.")
    content, _ = read_disabled(config_path, known)
    disabled = sorted(known - set(enabled))
    replacement = "DISABLED_MODULES=(" + " ".join(shlex.quote(x) for x in disabled) + ")"
    lines = content.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if ASSIGNMENT.fullmatch(line.rstrip("\n")):
            ending = "\n" if line.endswith("\n") else ""
            lines[i] = replacement + ending
            break
    original = config_path.stat()
    fd, temp_name = tempfile.mkstemp(prefix=".router.conf.", dir=str(config_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("".join(lines))
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, stat.S_IMODE(original.st_mode))
        os.chown(temp_name, original.st_uid, original.st_gid)
        os.replace(temp_name, config_path)
        dir_fd = os.open(config_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise
    return disabled


def main() -> int:
    parser = argparse.ArgumentParser(description="Správa zapnutí volitelných modulů router-control.")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--extra-dir", type=Path, required=True)
    parser.add_argument("--enabled", nargs="*", default=[])
    args = parser.parse_args()
    try:
        disabled = set_enabled(args.config, args.extra_dir, args.enabled)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Chyba: {exc}\n")
    print("Vypnuté moduly: " + (", ".join(disabled) if disabled else "žádné"))
    print("Změna se projeví při příštím spuštění router-menu.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
